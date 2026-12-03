/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_ASM_X25519_PIC_MIPS_H_
#define _UECC_ASM_X25519_PIC_MIPS_H_

/* ============================================================================
   PIC18 (XC8) constant-time F_{2^255-19} assembly helpers
   ============================================================================ */
#if (uECC_PLATFORM == uECC_pic18) && uECC_X25519_ASM_FE && (uECC_OPTIMIZATION_LEVEL >= 1)

#define uECC_PIC18_X25519_ADD_STEP \
    "movf postinc0,w,c \n" \
    "addwfc postinc1,w,c \n" \
    "movwf postinc2,c \n"

#define uECC_PIC18_X25519_SUB_STEP \
    "movf postinc1,w,c \n" \
    "subwfb postinc0,w,c \n" \
    "movwf postinc2,c \n"

#define uECC_PIC18_X25519_ADDC_4 \
    "addwfc postinc2,f,c \n" \
    "addwfc postinc2,f,c \n" \
    "addwfc postinc2,f,c \n" \
    "addwfc postinc2,f,c \n"

#define uECC_PIC18_X25519_SUBB_4 \
    "subwfb postinc2,f,c \n" \
    "subwfb postinc2,f,c \n" \
    "subwfb postinc2,f,c \n" \
    "subwfb postinc2,f,c \n"

#define uECC_PIC18_X25519_FOLD_ADD(lo, hi) \
    "movlw 0 \n" \
    "addwfc wreg,w,c \n" \
    "mullw 38 \n" \
    uECC_PIC18_LOAD_FSR(2, lo, hi) \
    "movf prodl,w,c \n" \
    "addwf postinc2,f,c \n" \
    "movlw 0 \n" \
    "addwfc postinc2,f,c \n" \
    "addwfc postinc2,f,c \n" \
    "addwfc postinc2,f,c \n" \
    uECC_PIC18_X25519_ADDC_4 \
    uECC_PIC18_X25519_ADDC_4 \
    uECC_PIC18_X25519_ADDC_4 \
    uECC_PIC18_X25519_ADDC_4 \
    uECC_PIC18_X25519_ADDC_4 \
    uECC_PIC18_X25519_ADDC_4 \
    uECC_PIC18_X25519_ADDC_4 \
    "movlw 0 \n" \
    "addwfc wreg,w,c \n" \
    "mullw 38 \n" \
    uECC_PIC18_LOAD_FSR(2, lo, hi) \
    "movf prodl,w,c \n" \
    "addwf indf2,f,c \n"

#define uECC_PIC18_X25519_FOLD_SUB(lo, hi) \
    "movlw 0 \n" \
    "addwfc wreg,w,c \n" \
    "xorlw 1 \n" \
    "mullw 38 \n" \
    uECC_PIC18_LOAD_FSR(2, lo, hi) \
    "movf prodl,w,c \n" \
    "subwf postinc2,f,c \n" \
    "movlw 0 \n" \
    "subwfb postinc2,f,c \n" \
    "subwfb postinc2,f,c \n" \
    "subwfb postinc2,f,c \n" \
    uECC_PIC18_X25519_SUBB_4 \
    uECC_PIC18_X25519_SUBB_4 \
    uECC_PIC18_X25519_SUBB_4 \
    uECC_PIC18_X25519_SUBB_4 \
    uECC_PIC18_X25519_SUBB_4 \
    uECC_PIC18_X25519_SUBB_4 \
    uECC_PIC18_X25519_SUBB_4 \
    "movlw 0 \n" \
    "addwfc wreg,w,c \n" \
    "xorlw 1 \n" \
    "mullw 38 \n" \
    uECC_PIC18_LOAD_FSR(2, lo, hi) \
    "movf prodl,w,c \n" \
    "subwf indf2,f,c \n"

#if uECC_X25519_ASM_HELPERS

#define uECC_PIC18_X25519_M121_STEP \
    "movf postinc0,w,c \n" \
    "movwf " uECC_PIC18_T0 ",b \n" \
    "mullw 041h \n" \
    "movf " uECC_PIC18_C0 ",w,b \n" \
    "addwf prodl,w,c \n" \
    "movwf postinc2,c \n" \
    "movlw 0 \n" \
    "addwfc prodh,w,c \n" \
    "addwf " uECC_PIC18_C1 ",w,b \n" \
    "movwf " uECC_PIC18_C0 ",b \n" \
    "movlw 0 \n" \
    "addwfc " uECC_PIC18_C2 ",f,b \n" \
    "movf " uECC_PIC18_T0 ",w,b \n" \
    "mullw 0DBh \n" \
    "movf " uECC_PIC18_C0 ",w,b \n" \
    "addwf prodl,w,c \n" \
    "movwf " uECC_PIC18_C0 ",b \n" \
    "movlw 0 \n" \
    "addwfc prodh,w,c \n" \
    "addwf " uECC_PIC18_C2 ",w,b \n" \
    "addwf " uECC_PIC18_T0 ",w,b \n" \
    "movwf " uECC_PIC18_C1 ",b \n" \
    "clrf " uECC_PIC18_C2 ",b \n" \
    "rlcf " uECC_PIC18_C2 ",f,b \n"

#define uECC_PIC18_X25519_M9_STEP \
    "movf postinc0,w,c \n" \
    "mullw 9 \n" \
    "movf " uECC_PIC18_C0 ",w,b \n" \
    "addwf prodl,w,c \n" \
    "movwf postinc2,c \n" \
    "movlw 0 \n" \
    "addwfc prodh,w,c \n" \
    "movwf " uECC_PIC18_C0 ",b \n"

#define uECC_PIC18_X25519_CSWAP_STEP \
    "movf indf0,w,c \n" \
    "xorwf indf1,w,c \n" \
    "andwf " uECC_PIC18_C0 ",w,b \n" \
    "xorwf postinc0,f,c \n" \
    "xorwf postinc1,f,c \n"

uECC_NOINLINE static void fe25519_add(uECC_word_t *r,
                                      const uECC_word_t *a,
                                      const uECC_word_t *b) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.result = (uint16_t)r;
    uECC_pic18_g.left = (uint16_t)a;
    uECC_pic18_g.right = (uint16_t)b;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(1)
        uECC_PIC18_SAVE_FSR(2)
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        uECC_PIC18_LOAD_FSR(1, uECC_PIC18_RIGHT, uECC_PIC18_RIGHT1)
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movlw 8 \n"
        "movwf " uECC_PIC18_CNT ",b \n"
        "bcf status,0,c \n"
        "uecc_p18_x25519_add_l1: \n"
        uECC_PIC18_X25519_ADD_STEP
        uECC_PIC18_X25519_ADD_STEP
        uECC_PIC18_X25519_ADD_STEP
        uECC_PIC18_X25519_ADD_STEP
        "decfsz " uECC_PIC18_CNT ",f,b \n"
        "bra uecc_p18_x25519_add_l1 \n"
        uECC_PIC18_X25519_FOLD_ADD(uECC_PIC18_RES, uECC_PIC18_RES1)
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(1)
        uECC_PIC18_RESTORE_FSR(2)
        uECC_PIC18_LEAVE
    );
}
#define asm_fe25519_add 1

uECC_NOINLINE static void fe25519_sub(uECC_word_t *r,
                                      const uECC_word_t *a,
                                      const uECC_word_t *b) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.result = (uint16_t)r;
    uECC_pic18_g.left = (uint16_t)a;
    uECC_pic18_g.right = (uint16_t)b;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(1)
        uECC_PIC18_SAVE_FSR(2)
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        uECC_PIC18_LOAD_FSR(1, uECC_PIC18_RIGHT, uECC_PIC18_RIGHT1)
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movlw 8 \n"
        "movwf " uECC_PIC18_CNT ",b \n"
        "bsf status,0,c \n"                /* C = 1: no borrow */
        "uecc_p18_x25519_sub_l1: \n"
        uECC_PIC18_X25519_SUB_STEP
        uECC_PIC18_X25519_SUB_STEP
        uECC_PIC18_X25519_SUB_STEP
        uECC_PIC18_X25519_SUB_STEP
        "decfsz " uECC_PIC18_CNT ",f,b \n"
        "bra uecc_p18_x25519_sub_l1 \n"
        uECC_PIC18_X25519_FOLD_SUB(uECC_PIC18_RES, uECC_PIC18_RES1)
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(1)
        uECC_PIC18_RESTORE_FSR(2)
        uECC_PIC18_LEAVE
    );
}
#define asm_fe25519_sub 1

#if uECC_SUPPORTS_x25519
uECC_NOINLINE static void fe25519_mul121665(uECC_word_t *r, const uECC_word_t *a) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.result = (uint16_t)r;
    uECC_pic18_g.left = (uint16_t)a;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(2)
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        /* 121665 = 0x01DB41; carry bytes in C0:C1:C2 (<= 0x01DB40). */
        "clrf " uECC_PIC18_C0 ",b \n"
        "clrf " uECC_PIC18_C1 ",b \n"
        "clrf " uECC_PIC18_C2 ",b \n"
        "movlw 16 \n"
        "movwf " uECC_PIC18_CNT ",b \n"
        "uecc_p18_x25519_m121_l1: \n"
        uECC_PIC18_X25519_M121_STEP
        uECC_PIC18_X25519_M121_STEP
        "decfsz " uECC_PIC18_CNT ",f,b \n"
        "bra uecc_p18_x25519_m121_l1 \n"
        /* Fold (C0, C1, C2) * 38 (< 4,623,270) into r[0..31]. */
        "movf " uECC_PIC18_C0 ",w,b \n"
        "mullw 38 \n"
        "movf prodl,w,c \n"
        "movwf " uECC_PIC18_T0 ",b \n"
        "movf prodh,w,c \n"
        "movwf " uECC_PIC18_T1 ",b \n"
        "movf " uECC_PIC18_C1 ",w,b \n"
        "mullw 38 \n"
        "movf " uECC_PIC18_T1 ",w,b \n"
        "addwf prodl,w,c \n"
        "movwf " uECC_PIC18_T1 ",b \n"
        "movlw 0 \n"
        "addwfc prodh,w,c \n"
        "movwf " uECC_PIC18_T2 ",b \n"
        "movf " uECC_PIC18_C2 ",w,b \n"
        "mullw 38 \n"
        "movf " uECC_PIC18_T2 ",w,b \n"
        "addwf prodl,w,c \n"
        "movwf " uECC_PIC18_T2 ",b \n"
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movf " uECC_PIC18_T0 ",w,b \n"
        "addwf postinc2,f,c \n"
        "movf " uECC_PIC18_T1 ",w,b \n"
        "addwfc postinc2,f,c \n"
        "movf " uECC_PIC18_T2 ",w,b \n"
        "addwfc postinc2,f,c \n"
        "movlw 0 \n"
        "addwfc postinc2,f,c \n"
        uECC_PIC18_X25519_ADDC_4
        uECC_PIC18_X25519_ADDC_4
        uECC_PIC18_X25519_ADDC_4
        uECC_PIC18_X25519_ADDC_4
        uECC_PIC18_X25519_ADDC_4
        uECC_PIC18_X25519_ADDC_4
        uECC_PIC18_X25519_ADDC_4
        /* Fold second carry * 38 into r[0..2] (cannot carry past r[2]). */
        "movlw 0 \n"
        "addwfc wreg,w,c \n"
        "mullw 38 \n"
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movf prodl,w,c \n"
        "addwf postinc2,f,c \n"
        "movlw 0 \n"
        "addwfc postinc2,f,c \n"
        "addwfc indf2,f,c \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(2)
        uECC_PIC18_LEAVE
    );
}
#define asm_fe25519_mul121665 1

#if !uECC_X25519_COMB
uECC_NOINLINE static void fe25519_mul9(uECC_word_t *r, const uECC_word_t *a) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.result = (uint16_t)r;
    uECC_pic18_g.left = (uint16_t)a;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(2)
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "clrf " uECC_PIC18_C0 ",b \n"
        "movlw 8 \n"
        "movwf " uECC_PIC18_CNT ",b \n"
        "uecc_p18_x25519_m9_l1: \n"
        uECC_PIC18_X25519_M9_STEP
        uECC_PIC18_X25519_M9_STEP
        uECC_PIC18_X25519_M9_STEP
        uECC_PIC18_X25519_M9_STEP
        "decfsz " uECC_PIC18_CNT ",f,b \n"
        "bra uecc_p18_x25519_m9_l1 \n"
        /* Fold carry * 38 (<= 304) into r[0..31]. */
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movf " uECC_PIC18_C0 ",w,b \n"
        "mullw 38 \n"
        "movf prodl,w,c \n"
        "addwf postinc2,f,c \n"
        "movf prodh,w,c \n"
        "addwfc postinc2,f,c \n"
        "movlw 0 \n"
        "addwfc postinc2,f,c \n"
        "addwfc postinc2,f,c \n"
        uECC_PIC18_X25519_ADDC_4
        uECC_PIC18_X25519_ADDC_4
        uECC_PIC18_X25519_ADDC_4
        uECC_PIC18_X25519_ADDC_4
        uECC_PIC18_X25519_ADDC_4
        uECC_PIC18_X25519_ADDC_4
        uECC_PIC18_X25519_ADDC_4
        /* Fold second carry * 38 into r[0..1] (cannot carry past r[1]). */
        "movlw 0 \n"
        "addwfc wreg,w,c \n"
        "mullw 38 \n"
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movf prodl,w,c \n"
        "addwf postinc2,f,c \n"
        "movlw 0 \n"
        "addwfc indf2,f,c \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(2)
        uECC_PIC18_LEAVE
    );
}
#define asm_fe25519_mul9 1
#endif /* !uECC_X25519_COMB */
#endif /* uECC_SUPPORTS_x25519 */

#if (uECC_SUPPORTS_x25519 && !uECC_X25519_PTR_SWAP) || uECC_X25519_COMB || uECC_SUPPORTS_ed25519
uECC_NOINLINE static void fe25519_cswap(uECC_word_t *a,
                                        uECC_word_t *b,
                                        uECC_word_t swap) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.left = (uint16_t)a;
    uECC_pic18_g.right = (uint16_t)b;
    uECC_pic18_g.num = swap;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(1)
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        uECC_PIC18_LOAD_FSR(1, uECC_PIC18_RIGHT, uECC_PIC18_RIGHT1)
        "movf " uECC_PIC18_NUM ",w,b \n"
        "sublw 0 \n"
        "movwf " uECC_PIC18_C0 ",b \n"
        "movlw 8 \n"
        "movwf " uECC_PIC18_CNT ",b \n"
        "uecc_p18_x25519_cswap_l: \n"
        uECC_PIC18_X25519_CSWAP_STEP
        uECC_PIC18_X25519_CSWAP_STEP
        uECC_PIC18_X25519_CSWAP_STEP
        uECC_PIC18_X25519_CSWAP_STEP
        "decfsz " uECC_PIC18_CNT ",f,b \n"
        "bra uecc_p18_x25519_cswap_l \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(1)
        uECC_PIC18_LEAVE
    );
}
#define asm_fe25519_cswap 1
#endif /* (uECC_SUPPORTS_x25519 && !uECC_X25519_PTR_SWAP) || uECC_X25519_COMB || uECC_SUPPORTS_ed25519 */

#undef uECC_PIC18_X25519_M121_STEP
#undef uECC_PIC18_X25519_M9_STEP
#undef uECC_PIC18_X25519_CSWAP_STEP

#endif /* uECC_X25519_ASM_HELPERS */

#if uECC_X25519_ASM_ADDSUB
/* Fused sum = a + b, diff = a - b (mod 2^256 - 38) sharing one ENTER/LEAVE and FSR save/restore.
   Stores diff pointer in uECC_PIC18_C0:C1 (scratch[6..7]); sum != diff and neither aliases a or b. */
uECC_NOINLINE static void fe25519_addsub(uECC_word_t *sum,
                                         uECC_word_t *diff,
                                         const uECC_word_t *a,
                                         const uECC_word_t *b) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.result = (uint16_t)sum;
    uECC_pic18_g.left = (uint16_t)a;
    uECC_pic18_g.right = (uint16_t)b;
    uECC_pic18_g.scratch[6] = (uint8_t)(uint16_t)diff;
    uECC_pic18_g.scratch[7] = (uint8_t)((uint16_t)diff >> 8);
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(1)
        uECC_PIC18_SAVE_FSR(2)
        /* Pass 1: sum = a + b. */
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        uECC_PIC18_LOAD_FSR(1, uECC_PIC18_RIGHT, uECC_PIC18_RIGHT1)
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movlw 8 \n"
        "movwf " uECC_PIC18_CNT ",b \n"
        "bcf status,0,c \n"
        "uecc_p18_x25519_as_l1: \n"
        uECC_PIC18_X25519_ADD_STEP
        uECC_PIC18_X25519_ADD_STEP
        uECC_PIC18_X25519_ADD_STEP
        uECC_PIC18_X25519_ADD_STEP
        "decfsz " uECC_PIC18_CNT ",f,b \n"
        "bra uecc_p18_x25519_as_l1 \n"
        uECC_PIC18_X25519_FOLD_ADD(uECC_PIC18_RES, uECC_PIC18_RES1)
        /* Pass 2: diff = a - b. */
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1)
        uECC_PIC18_LOAD_FSR(1, uECC_PIC18_RIGHT, uECC_PIC18_RIGHT1)
        uECC_PIC18_LOAD_FSR(2, uECC_PIC18_C0, uECC_PIC18_C1)
        "movlw 8 \n"
        "movwf " uECC_PIC18_CNT ",b \n"
        "bsf status,0,c \n"
        "uecc_p18_x25519_as_l2: \n"
        uECC_PIC18_X25519_SUB_STEP
        uECC_PIC18_X25519_SUB_STEP
        uECC_PIC18_X25519_SUB_STEP
        uECC_PIC18_X25519_SUB_STEP
        "decfsz " uECC_PIC18_CNT ",f,b \n"
        "bra uecc_p18_x25519_as_l2 \n"
        uECC_PIC18_X25519_FOLD_SUB(uECC_PIC18_C0, uECC_PIC18_C1)
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(1)
        uECC_PIC18_RESTORE_FSR(2)
        uECC_PIC18_LEAVE
    );
}
#define asm_fe25519_addsub 1
#endif /* uECC_X25519_ASM_ADDSUB */

#undef uECC_PIC18_X25519_ADD_STEP
#undef uECC_PIC18_X25519_SUB_STEP
#undef uECC_PIC18_X25519_ADDC_4
#undef uECC_PIC18_X25519_SUBB_4
#undef uECC_PIC18_X25519_FOLD_ADD
#undef uECC_PIC18_X25519_FOLD_SUB

/* ============================================================================
   PIC24 / dsPIC (XC16 / XC-DSC) constant-time F_{2^255-19} assembly helpers
   ============================================================================ */
#elif (uECC_PLATFORM == uECC_pic24) && uECC_X25519_ASM_FE

#define uECC_PIC24_X25519_ADD16(dst, pa, pb) \
    "mov [" pa "++], w4 \n\t" \
    "add w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "addc w4, [" pb "++], [" dst "++] \n\t"

#define uECC_PIC24_X25519_SUB16(dst, pa, pb) \
    "mov [" pa "++], w4 \n\t" \
    "sub w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t" \
    "mov [" pa "++], w4 \n\t" \
    "subb w4, [" pb "++], [" dst "++] \n\t"

/* Fold C (in SR.C) * 38 into dst[0..15] (dst = &r[16] on entry; w5 = 0, w7 = 38; w5 stays 0). */
#define uECC_PIC24_X25519_FOLD_ADD(dst) \
    "addc w5, #0, w4 \n\t" \
    "mul.uu w7, w4, w4 \n\t" \
    "sub #32, " dst " \n\t" \
    "add w4, [" dst "], [" dst "++] \n\t" \
    "repeat #14 \n\t" \
    "addc w5, [" dst "], [" dst "++] \n\t" \
    "addc w5, #0, w4 \n\t" \
    "mul.uu w7, w4, w4 \n\t" \
    "sub #32, " dst " \n\t" \
    "add w4, [" dst "], [" dst "] \n\t"

/* Fold -(!C) * 38 into dst[0..15] (dst = &r[16] on entry; w5 = 0, w7 = 38). */
#define uECC_PIC24_X25519_FOLD_SUB(dst) \
    "subb w5, #0, w4 \n\t" \
    "and w4, w7, w4 \n\t" \
    "sub #32, " dst " \n\t" \
    "subr w4, [" dst "], [" dst "++] \n\t" \
    "repeat #14 \n\t" \
    "subbr w5, [" dst "], [" dst "++] \n\t" \
    "subb w5, #0, w4 \n\t" \
    "and w4, w7, w4 \n\t" \
    "sub #32, " dst " \n\t" \
    "subr w4, [" dst "], [" dst "] \n\t"

#if uECC_X25519_ASM_HELPERS

uECC_NOINLINE static void fe25519_add(uint16_t *r, const uint16_t *a, const uint16_t *b) {
    register uint16_t *w0 __asm__("w0") = r;
    register const uint16_t *w1 __asm__("w1") = a;
    register const uint16_t *w2 __asm__("w2") = b;
    __asm__ volatile (
        "mov #0, w5 \n\t"
        "mov #38, w7 \n\t"
        uECC_PIC24_X25519_ADD16("w0", "w1", "w2")
        uECC_PIC24_X25519_FOLD_ADD("w0")
        : "+r" (w0), "+r" (w1), "+r" (w2)
        :
        : "w4", "w5", "w7", "cc", "memory"
    );
}
#define asm_fe25519_add 1

uECC_NOINLINE static void fe25519_sub(uint16_t *r, const uint16_t *a, const uint16_t *b) {
    register uint16_t *w0 __asm__("w0") = r;
    register const uint16_t *w1 __asm__("w1") = a;
    register const uint16_t *w2 __asm__("w2") = b;
    __asm__ volatile (
        "mov #0, w5 \n\t"
        "mov #38, w7 \n\t"
        uECC_PIC24_X25519_SUB16("w0", "w1", "w2")
        uECC_PIC24_X25519_FOLD_SUB("w0")
        : "+r" (w0), "+r" (w1), "+r" (w2)
        :
        : "w4", "w5", "w7", "cc", "memory"
    );
}
#define asm_fe25519_sub 1

#define uECC_PIC24_X25519_M121_STEP \
    "mov [w1++], w6 \n\t" \
    "mul.uu w7, w6, w2 \n\t" \
    "add w2, w4, [w0++] \n\t" \
    "addc w3, w5, w4 \n\t" \
    "add w4, w6, w4 \n\t" \
    "addc w8, #0, w5 \n\t"

#if uECC_SUPPORTS_x25519
uECC_NOINLINE static void fe25519_mul121665(uint16_t *r, const uint16_t *a) {
    register uint16_t *w0 __asm__("w0") = r;
    register const uint16_t *w1 __asm__("w1") = a;
    __asm__ volatile (
        "mov #0xDB41, w7 \n\t"
        "mov #0, w4 \n\t"
        "mov #0, w5 \n\t"
        "mov #0, w8 \n\t"
        "mov #2, w9 \n\t"
        "1: \n\t"
        uECC_PIC24_X25519_M121_STEP
        uECC_PIC24_X25519_M121_STEP
        uECC_PIC24_X25519_M121_STEP
        uECC_PIC24_X25519_M121_STEP
        uECC_PIC24_X25519_M121_STEP
        uECC_PIC24_X25519_M121_STEP
        uECC_PIC24_X25519_M121_STEP
        uECC_PIC24_X25519_M121_STEP
        "dec w9, w9 \n\t"
        "bra nz, 1b \n\t"
        /* Fold carry = (w5:w4) * 38 (<= 4,623,232 = 0x00468B80) into r[0..15]. */
        "mov #38, w7 \n\t"
        "mul.uu w7, w4, w2 \n\t"        /* w3:w2 = c_lo * 38 */
        "neg w5, w5 \n\t"               /* w5 = 0xFFFF if c_hi == 1 else 0 */
        "and w5, w7, w5 \n\t"           /* w5 = c_hi * 38 */
        "add w3, w5, w3 \n\t"           /* w3:w2 = fold (no carry) */
        "sub #32, w0 \n\t"
        "add w2, [w0], [w0++] \n\t"
        "addc w3, [w0], [w0++] \n\t"
        "repeat #13 \n\t"
        "addc w8, [w0], [w0++] \n\t"
        /* Fold second carry * 38 into r[0..1] (cannot carry past r[1]). */
        "addc w8, #0, w4 \n\t"
        "mul.uu w7, w4, w4 \n\t"
        "sub #32, w0 \n\t"
        "add w4, [w0], [w0++] \n\t"
        "addc w8, [w0], [w0] \n\t"
        : "+r" (w0), "+r" (w1)
        :
        : "w2", "w3", "w4", "w5", "w6", "w7", "w8", "w9", "cc", "memory"
    );
}
#define asm_fe25519_mul121665 1
#undef uECC_PIC24_X25519_M121_STEP

#if !uECC_X25519_COMB
#define uECC_PIC24_X25519_M9_STEP \
    "mov [w1++], w2 \n\t" \
    "mul.uu w7, w2, w4 \n\t" \
    "add w4, w3, [w0++] \n\t" \
    "addc w5, #0, w3 \n\t"

uECC_NOINLINE static void fe25519_mul9(uint16_t *r, const uint16_t *a) {
    register uint16_t *w0 __asm__("w0") = r;
    register const uint16_t *w1 __asm__("w1") = a;
    __asm__ volatile (
        "mov #9, w7 \n\t"
        "mov #0, w3 \n\t"
        "mov #2, w6 \n\t"
        "1: \n\t"
        uECC_PIC24_X25519_M9_STEP
        uECC_PIC24_X25519_M9_STEP
        uECC_PIC24_X25519_M9_STEP
        uECC_PIC24_X25519_M9_STEP
        uECC_PIC24_X25519_M9_STEP
        uECC_PIC24_X25519_M9_STEP
        uECC_PIC24_X25519_M9_STEP
        uECC_PIC24_X25519_M9_STEP
        "dec w6, w6 \n\t"
        "bra nz, 1b \n\t"
        /* Fold carry * 38 (<= 304) into r[0..15] (w5 = 0 from mul.uu). */
        "mov #38, w7 \n\t"
        "mul.uu w7, w3, w4 \n\t"
        "sub #32, w0 \n\t"
        "add w4, [w0], [w0++] \n\t"
        "repeat #14 \n\t"
        "addc w5, [w0], [w0++] \n\t"
        "addc w5, #0, w4 \n\t"
        "mul.uu w7, w4, w4 \n\t"
        "sub #32, w0 \n\t"
        "add w4, [w0], [w0] \n\t"
        : "+r" (w0), "+r" (w1)
        :
        : "w2", "w3", "w4", "w5", "w6", "w7", "cc", "memory"
    );
}
#define asm_fe25519_mul9 1
#undef uECC_PIC24_X25519_M9_STEP
#endif /* !uECC_X25519_COMB */
#endif /* uECC_SUPPORTS_x25519 */

#if (uECC_SUPPORTS_x25519 && !uECC_X25519_PTR_SWAP) || uECC_X25519_COMB || uECC_SUPPORTS_ed25519
#define uECC_PIC24_X25519_CSWAP_STEP \
    "mov [w0], w4 \n\t" \
    "xor w4, [w1], w5 \n\t" \
    "and w5, w2, w5 \n\t" \
    "xor w5, [w0], [w0++] \n\t" \
    "xor w5, [w1], [w1++] \n\t"

uECC_NOINLINE static void fe25519_cswap(uint16_t *a, uint16_t *b, uint16_t swap) {
    register uint16_t *w0 __asm__("w0") = a;
    register uint16_t *w1 __asm__("w1") = b;
    register uint16_t w2 __asm__("w2") = swap;
    __asm__ volatile (
        "neg w2, w2 \n\t"
        "mov #2, w3 \n\t"
        "1: \n\t"
        uECC_PIC24_X25519_CSWAP_STEP
        uECC_PIC24_X25519_CSWAP_STEP
        uECC_PIC24_X25519_CSWAP_STEP
        uECC_PIC24_X25519_CSWAP_STEP
        uECC_PIC24_X25519_CSWAP_STEP
        uECC_PIC24_X25519_CSWAP_STEP
        uECC_PIC24_X25519_CSWAP_STEP
        uECC_PIC24_X25519_CSWAP_STEP
        "dec w3, w3 \n\t"
        "bra nz, 1b \n\t"
        : "+r" (w0), "+r" (w1), "+r" (w2)
        :
        : "w3", "w4", "w5", "cc", "memory"
    );
}
#define asm_fe25519_cswap 1
#undef uECC_PIC24_X25519_CSWAP_STEP
#endif /* (uECC_SUPPORTS_x25519 && !uECC_X25519_PTR_SWAP) || uECC_X25519_COMB || uECC_SUPPORTS_ed25519 */

#endif /* uECC_X25519_ASM_HELPERS */

#if uECC_X25519_ASM_ADDSUB
/* Fused sum = a + b, diff = a - b (mod 2^256 - 38); sum != diff and neither aliases a or b.
   Uses only caller-saved w0..w7 (0 pushes). */
uECC_NOINLINE static void fe25519_addsub(uint16_t *sum,
                                         uint16_t *diff,
                                         const uint16_t *a,
                                         const uint16_t *b) {
    register uint16_t *w0 __asm__("w0") = sum;
    register uint16_t *w1 __asm__("w1") = diff;
    register const uint16_t *w2 __asm__("w2") = a;
    register const uint16_t *w3 __asm__("w3") = b;
    __asm__ volatile (
        "mov #0, w5 \n\t"
        "mov #38, w7 \n\t"
        uECC_PIC24_X25519_ADD16("w0", "w2", "w3")
        uECC_PIC24_X25519_FOLD_ADD("w0")
        "sub #32, w2 \n\t"
        "sub #32, w3 \n\t"
        uECC_PIC24_X25519_SUB16("w1", "w2", "w3")
        uECC_PIC24_X25519_FOLD_SUB("w1")
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3)
        :
        : "w4", "w5", "w7", "cc", "memory"
    );
}
#define asm_fe25519_addsub 1
#endif /* uECC_X25519_ASM_ADDSUB */

#undef uECC_PIC24_X25519_ADD16
#undef uECC_PIC24_X25519_SUB16
#undef uECC_PIC24_X25519_FOLD_ADD
#undef uECC_PIC24_X25519_FOLD_SUB

/* ============================================================================
   dsPIC33A (XC-DSC, 32-bit) constant-time F_{2^255-19} assembly helpers
   ============================================================================ */
#elif (uECC_PLATFORM == uECC_dspic33a) && uECC_X25519_ASM_FE

#define uECC_33A_X25519_ADD8(dst, pa, pb) \
    "mov.l [" pa "+0], w4 \n\t" \
    "add.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+4], w4 \n\t" \
    "addc.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+8], w4 \n\t" \
    "addc.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+12], w4 \n\t" \
    "addc.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+16], w4 \n\t" \
    "addc.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+20], w4 \n\t" \
    "addc.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+24], w4 \n\t" \
    "addc.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+28], w4 \n\t" \
    "addc.l w4, [" pb "++], [" dst "++] \n\t"

#define uECC_33A_X25519_SUB8(dst, pa, pb) \
    "mov.l [" pa "+0], w4 \n\t" \
    "sub.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+4], w4 \n\t" \
    "subb.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+8], w4 \n\t" \
    "subb.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+12], w4 \n\t" \
    "subb.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+16], w4 \n\t" \
    "subb.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+20], w4 \n\t" \
    "subb.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+24], w4 \n\t" \
    "subb.l w4, [" pb "++], [" dst "++] \n\t" \
    "mov.l [" pa "+28], w4 \n\t" \
    "subb.l w4, [" pb "++], [" dst "++] \n\t"

/* Fold C * 38 into dst[0..7] (dst = &r[8] on entry; w6 = 0, w7 = 38; scratch w4:w5). */
#define uECC_33A_X25519_FOLD_ADD(dst) \
    "addc.l w6, #0, w4 \n\t" \
    "sub.l " dst ", #32, " dst " \n\t" \
    "muluu.d w4, w7, w4 \n\t" \
    "add.l w4, [" dst "], [" dst "++] \n\t" \
    "addc.l w6, [" dst "], [" dst "++] \n\t" \
    "addc.l w6, [" dst "], [" dst "++] \n\t" \
    "addc.l w6, [" dst "], [" dst "++] \n\t" \
    "addc.l w6, [" dst "], [" dst "++] \n\t" \
    "addc.l w6, [" dst "], [" dst "++] \n\t" \
    "addc.l w6, [" dst "], [" dst "++] \n\t" \
    "addc.l w6, [" dst "], [" dst "++] \n\t" \
    "addc.l w6, #0, w4 \n\t" \
    "sub.l " dst ", #32, " dst " \n\t" \
    "muluu.d w4, w7, w4 \n\t" \
    "add.l w4, [" dst "], [" dst "] \n\t"

/* Fold -(!C) * 38 into dst[0..7] (dst = &r[8] on entry; w6 = 0, w7 = 38; scratch w4). */
#define uECC_33A_X25519_FOLD_SUB(dst) \
    "subb.l w4, w4, w4 \n\t" \
    "sub.l " dst ", #32, " dst " \n\t" \
    "and.l w4, w7, w4 \n\t" \
    "subr.l w4, [" dst "], [" dst "++] \n\t" \
    "subbr.l w6, [" dst "], [" dst "++] \n\t" \
    "subbr.l w6, [" dst "], [" dst "++] \n\t" \
    "subbr.l w6, [" dst "], [" dst "++] \n\t" \
    "subbr.l w6, [" dst "], [" dst "++] \n\t" \
    "subbr.l w6, [" dst "], [" dst "++] \n\t" \
    "subbr.l w6, [" dst "], [" dst "++] \n\t" \
    "subbr.l w6, [" dst "], [" dst "++] \n\t" \
    "subb.l w4, w4, w4 \n\t" \
    "sub.l " dst ", #32, " dst " \n\t" \
    "and.l w4, w7, w4 \n\t" \
    "subr.l w4, [" dst "], [" dst "] \n\t"

#if uECC_X25519_ASM_HELPERS

uECC_NOINLINE static void fe25519_add(uint32_t *r, const uint32_t *a, const uint32_t *b) {
    register uint32_t *w0 __asm__("w0") = r;
    register const uint32_t *w1 __asm__("w1") = a;
    register const uint32_t *w2 __asm__("w2") = b;
    __asm__ volatile (
        "clr.l w6 \n\t"
        "movs.l #38, w7 \n\t"
        uECC_33A_X25519_ADD8("w0", "w1", "w2")
        uECC_33A_X25519_FOLD_ADD("w0")
        : "+r" (w0), "+r" (w1), "+r" (w2)
        :
        : "w4", "w5", "w6", "w7", "cc", "memory"
    );
}
#define asm_fe25519_add 1

uECC_NOINLINE static void fe25519_sub(uint32_t *r, const uint32_t *a, const uint32_t *b) {
    register uint32_t *w0 __asm__("w0") = r;
    register const uint32_t *w1 __asm__("w1") = a;
    register const uint32_t *w2 __asm__("w2") = b;
    __asm__ volatile (
        "clr.l w6 \n\t"
        "movs.l #38, w7 \n\t"
        uECC_33A_X25519_SUB8("w0", "w1", "w2")
        uECC_33A_X25519_FOLD_SUB("w0")
        : "+r" (w0), "+r" (w1), "+r" (w2)
        :
        : "w4", "w6", "w7", "cc", "memory"
    );
}
#define asm_fe25519_sub 1

#define uECC_33A_X25519_MS_STEP(off) \
    "mov.l [w1+" #off "], w6 \n\t" \
    "muluu.d w6, w2, w4 \n\t" \
    "add.l w4, w3, [w0++] \n\t" \
    "addc.l w5, #0, w3 \n\t"

#if uECC_SUPPORTS_x25519
uECC_NOINLINE static void fe25519_mul_small_33a(uint32_t *r, const uint32_t *a, uint32_t k) {
    register uint32_t *w0 __asm__("w0") = r;
    register const uint32_t *w1 __asm__("w1") = a;
    register uint32_t w2 __asm__("w2") = k;
    __asm__ volatile (
        "clr.l w3 \n\t"
        uECC_33A_X25519_MS_STEP(0)
        uECC_33A_X25519_MS_STEP(4)
        uECC_33A_X25519_MS_STEP(8)
        uECC_33A_X25519_MS_STEP(12)
        uECC_33A_X25519_MS_STEP(16)
        uECC_33A_X25519_MS_STEP(20)
        uECC_33A_X25519_MS_STEP(24)
        uECC_33A_X25519_MS_STEP(28)
        /* Fold carry * 38 (< 4,623,270) into r[0..7]. */
        "movs.l #38, w7 \n\t"
        "sub.l w0, #32, w0 \n\t"
        "muluu.d w3, w7, w4 \n\t"       /* w4 = carry * 38, w5 = 0 */
        "add.l w4, [w0], [w0++] \n\t"
        "addc.l w5, [w0], [w0++] \n\t"
        "addc.l w5, [w0], [w0++] \n\t"
        "addc.l w5, [w0], [w0++] \n\t"
        "addc.l w5, [w0], [w0++] \n\t"
        "addc.l w5, [w0], [w0++] \n\t"
        "addc.l w5, [w0], [w0++] \n\t"
        "addc.l w5, [w0], [w0++] \n\t"
        "addc.l w5, #0, w3 \n\t"
        "sub.l w0, #32, w0 \n\t"
        "muluu.d w3, w7, w4 \n\t"
        "add.l w4, [w0], [w0] \n\t"
        : "+r" (w0), "+r" (w1), "+r" (w2)
        :
        : "w3", "w4", "w5", "w6", "w7", "cc", "memory"
    );
}
#define fe25519_mul121665(r, a) fe25519_mul_small_33a((r), (a), 121665u)
#define fe25519_mul9(r, a)      fe25519_mul_small_33a((r), (a), 9u)
#define asm_fe25519_mul121665 1
#define asm_fe25519_mul9 1
#endif /* uECC_SUPPORTS_x25519 */
#undef uECC_33A_X25519_MS_STEP

#if (uECC_SUPPORTS_x25519 && !uECC_X25519_PTR_SWAP) || uECC_X25519_COMB || uECC_SUPPORTS_ed25519
#define uECC_33A_X25519_CSWAP_STEP \
    "mov.l [w0], w3 \n\t" \
    "xor.l w3, [w1], w5 \n\t" \
    "and.l w5, w2, w5 \n\t" \
    "xor.l w5, [w0], [w0++] \n\t" \
    "xor.l w5, [w1], [w1++] \n\t"

uECC_NOINLINE static void fe25519_cswap(uint32_t *a, uint32_t *b, uint32_t swap) {
    register uint32_t *w0 __asm__("w0") = a;
    register uint32_t *w1 __asm__("w1") = b;
    register uint32_t w2 __asm__("w2") = swap;
    __asm__ volatile (
        "subr.l w2, #0, w2 \n\t"
        uECC_33A_X25519_CSWAP_STEP
        uECC_33A_X25519_CSWAP_STEP
        uECC_33A_X25519_CSWAP_STEP
        uECC_33A_X25519_CSWAP_STEP
        uECC_33A_X25519_CSWAP_STEP
        uECC_33A_X25519_CSWAP_STEP
        uECC_33A_X25519_CSWAP_STEP
        uECC_33A_X25519_CSWAP_STEP
        : "+r" (w0), "+r" (w1), "+r" (w2)
        :
        : "w3", "w5", "cc", "memory"
    );
}
#define asm_fe25519_cswap 1
#undef uECC_33A_X25519_CSWAP_STEP
#endif /* (uECC_SUPPORTS_x25519 && !uECC_X25519_PTR_SWAP) || uECC_X25519_COMB || uECC_SUPPORTS_ed25519 */

#endif /* uECC_X25519_ASM_HELPERS */

#if uECC_X25519_ASM_ADDSUB
/* Fused sum = a + b, diff = a - b (mod 2^256 - 38); uses only caller-saved w0..w7. */
uECC_NOINLINE static void fe25519_addsub(uint32_t *sum,
                                         uint32_t *diff,
                                         const uint32_t *a,
                                         const uint32_t *b) {
    register uint32_t *w0 __asm__("w0") = sum;
    register uint32_t *w1 __asm__("w1") = diff;
    register const uint32_t *w2 __asm__("w2") = a;
    register const uint32_t *w3 __asm__("w3") = b;
    __asm__ volatile (
        "clr.l w6 \n\t"
        "movs.l #38, w7 \n\t"
        uECC_33A_X25519_ADD8("w0", "w2", "w3")
        uECC_33A_X25519_FOLD_ADD("w0")
        "sub.l w3, #32, w3 \n\t"
        uECC_33A_X25519_SUB8("w1", "w2", "w3")
        uECC_33A_X25519_FOLD_SUB("w1")
        : "+r" (w0), "+r" (w1), "+r" (w2), "+r" (w3)
        :
        : "w4", "w5", "w6", "w7", "cc", "memory"
    );
}
#define asm_fe25519_addsub 1
#endif /* uECC_X25519_ASM_ADDSUB */

#undef uECC_33A_X25519_ADD8
#undef uECC_33A_X25519_SUB8
#undef uECC_33A_X25519_FOLD_ADD
#undef uECC_33A_X25519_FOLD_SUB

/* ============================================================================
   MIPS32 / microMIPS (XC32) constant-time F_{2^255-19} assembly helpers
   ============================================================================ */
#elif (uECC_PLATFORM == uECC_mips) && uECC_X25519_ASM_FE

#define uECC_MIPS_X25519_ADD_STEP(ri, off) \
    "lw %[" #ri "], " #off "(%[pa]) \n\t" \
    "lw %[b], " #off "(%[pb]) \n\t" \
    "addu %[" #ri "], %[" #ri "], %[c] \n\t" \
    "sltu %[c], %[" #ri "], %[c] \n\t" \
    "addu %[" #ri "], %[" #ri "], %[b] \n\t" \
    "sltu %[t], %[" #ri "], %[b] \n\t" \
    "or %[c], %[c], %[t] \n\t"

#define uECC_MIPS_X25519_SUB_STEP(ri, off) \
    "lw %[" #ri "], " #off "(%[pa]) \n\t" \
    "lw %[b], " #off "(%[pb]) \n\t" \
    "sltu %[t], %[" #ri "], %[b] \n\t" \
    "subu %[" #ri "], %[" #ri "], %[b] \n\t" \
    "sltu %[b], %[" #ri "], %[c] \n\t" \
    "subu %[" #ri "], %[" #ri "], %[c] \n\t" \
    "or %[c], %[t], %[b] \n\t"

#define uECC_MIPS_X25519_FOLD_ADD_REGS(dst) \
    "subu %[c], $0, %[c] \n\t" \
    "andi %[c], %[c], 38 \n\t" \
    "addu %[r0], %[r0], %[c] \n\t" \
    "sltu %[c], %[r0], %[c] \n\t" \
    "addu %[r1], %[r1], %[c] \n\t" \
    "sltu %[c], %[r1], %[c] \n\t" \
    "addu %[r2], %[r2], %[c] \n\t" \
    "sltu %[c], %[r2], %[c] \n\t" \
    "addu %[r3], %[r3], %[c] \n\t" \
    "sltu %[c], %[r3], %[c] \n\t" \
    "addu %[r4], %[r4], %[c] \n\t" \
    "sltu %[c], %[r4], %[c] \n\t" \
    "addu %[r5], %[r5], %[c] \n\t" \
    "sltu %[c], %[r5], %[c] \n\t" \
    "addu %[r6], %[r6], %[c] \n\t" \
    "sltu %[c], %[r6], %[c] \n\t" \
    "addu %[r7], %[r7], %[c] \n\t" \
    "sltu %[c], %[r7], %[c] \n\t" \
    "subu %[c], $0, %[c] \n\t" \
    "andi %[c], %[c], 38 \n\t" \
    "addu %[r0], %[r0], %[c] \n\t" \
    "sw %[r0], 0(%[" dst "]) \n\t" \
    "sw %[r1], 4(%[" dst "]) \n\t" \
    "sw %[r2], 8(%[" dst "]) \n\t" \
    "sw %[r3], 12(%[" dst "]) \n\t" \
    "sw %[r4], 16(%[" dst "]) \n\t" \
    "sw %[r5], 20(%[" dst "]) \n\t" \
    "sw %[r6], 24(%[" dst "]) \n\t" \
    "sw %[r7], 28(%[" dst "]) \n\t"

#define uECC_MIPS_X25519_FOLD_SUB_REGS(dst) \
    "subu %[c], $0, %[c] \n\t" \
    "andi %[c], %[c], 38 \n\t" \
    "sltu %[t], %[r0], %[c] \n\t" \
    "subu %[r0], %[r0], %[c] \n\t" \
    "sltu %[b], %[r1], %[t] \n\t" \
    "subu %[r1], %[r1], %[t] \n\t" \
    "sltu %[t], %[r2], %[b] \n\t" \
    "subu %[r2], %[r2], %[b] \n\t" \
    "sltu %[b], %[r3], %[t] \n\t" \
    "subu %[r3], %[r3], %[t] \n\t" \
    "sltu %[t], %[r4], %[b] \n\t" \
    "subu %[r4], %[r4], %[b] \n\t" \
    "sltu %[b], %[r5], %[t] \n\t" \
    "subu %[r5], %[r5], %[t] \n\t" \
    "sltu %[t], %[r6], %[b] \n\t" \
    "subu %[r6], %[r6], %[b] \n\t" \
    "sltu %[b], %[r7], %[t] \n\t" \
    "subu %[r7], %[r7], %[t] \n\t" \
    "subu %[b], $0, %[b] \n\t" \
    "andi %[b], %[b], 38 \n\t" \
    "subu %[r0], %[r0], %[b] \n\t" \
    "sw %[r0], 0(%[" dst "]) \n\t" \
    "sw %[r1], 4(%[" dst "]) \n\t" \
    "sw %[r2], 8(%[" dst "]) \n\t" \
    "sw %[r3], 12(%[" dst "]) \n\t" \
    "sw %[r4], 16(%[" dst "]) \n\t" \
    "sw %[r5], 20(%[" dst "]) \n\t" \
    "sw %[r6], 24(%[" dst "]) \n\t" \
    "sw %[r7], 28(%[" dst "]) \n\t"

#if uECC_X25519_ASM_HELPERS

uECC_NOINLINE static void fe25519_add(uint32_t *r, const uint32_t *a, const uint32_t *b_in) {
    uint32_t r0, r1, r2, r3, r4, r5, r6, r7, b, c, t;
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        "lw %[r0], 0(%[pa]) \n\t"
        "lw %[b], 0(%[pb]) \n\t"
        "addu %[r0], %[r0], %[b] \n\t"
        "sltu %[c], %[r0], %[b] \n\t"
        uECC_MIPS_X25519_ADD_STEP(r1, 4)
        uECC_MIPS_X25519_ADD_STEP(r2, 8)
        uECC_MIPS_X25519_ADD_STEP(r3, 12)
        uECC_MIPS_X25519_ADD_STEP(r4, 16)
        uECC_MIPS_X25519_ADD_STEP(r5, 20)
        uECC_MIPS_X25519_ADD_STEP(r6, 24)
        uECC_MIPS_X25519_ADD_STEP(r7, 28)
        uECC_MIPS_X25519_FOLD_ADD_REGS("res")
        ".set pop \n\t"
        : [r0] "=&r" (r0), [r1] "=&r" (r1), [r2] "=&r" (r2), [r3] "=&r" (r3),
          [r4] "=&r" (r4), [r5] "=&r" (r5), [r6] "=&r" (r6), [r7] "=&r" (r7),
          [b] "=&r" (b), [c] "=&r" (c), [t] "=&r" (t)
        : [res] "r" (r), [pa] "r" (a), [pb] "r" (b_in)
        : "memory"
    );
}
#define asm_fe25519_add 1

uECC_NOINLINE static void fe25519_sub(uint32_t *r, const uint32_t *a, const uint32_t *b_in) {
    uint32_t r0, r1, r2, r3, r4, r5, r6, r7, b, c, t;
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        "lw %[r0], 0(%[pa]) \n\t"
        "lw %[b], 0(%[pb]) \n\t"
        "sltu %[c], %[r0], %[b] \n\t"
        "subu %[r0], %[r0], %[b] \n\t"
        uECC_MIPS_X25519_SUB_STEP(r1, 4)
        uECC_MIPS_X25519_SUB_STEP(r2, 8)
        uECC_MIPS_X25519_SUB_STEP(r3, 12)
        uECC_MIPS_X25519_SUB_STEP(r4, 16)
        uECC_MIPS_X25519_SUB_STEP(r5, 20)
        uECC_MIPS_X25519_SUB_STEP(r6, 24)
        uECC_MIPS_X25519_SUB_STEP(r7, 28)
        uECC_MIPS_X25519_FOLD_SUB_REGS("res")
        ".set pop \n\t"
        : [r0] "=&r" (r0), [r1] "=&r" (r1), [r2] "=&r" (r2), [r3] "=&r" (r3),
          [r4] "=&r" (r4), [r5] "=&r" (r5), [r6] "=&r" (r6), [r7] "=&r" (r7),
          [b] "=&r" (b), [c] "=&r" (c), [t] "=&r" (t)
        : [res] "r" (r), [pa] "r" (a), [pb] "r" (b_in)
        : "memory"
    );
}
#define asm_fe25519_sub 1

/* Constant-time r = (a * k) mod (2^256 - 38) for public k <= 121665.
   Schedules >= 2 non-MDU instructions after every multu before mflo/mfhi (0 nops) and puts
   public k (and 38) in rt so MDU timing never depends on secret operands. */
#if uECC_SUPPORTS_x25519
uECC_NOINLINE static void fe25519_mul_small_mips(uint32_t *r, const uint32_t *a, uint32_t k) {
    uint32_t r0, r1, r2, r3, r4, r5, r6, r7, u, c, h, t, c38;
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        "lw %[u], 0(%[pa]) \n\t"
        "multu %[u], %[k] \n\t"
        "lw %[u], 4(%[pa]) \n\t"
        "li %[c38], 38 \n\t"
        "mflo %[r0] \n\t"
        "mfhi %[c] \n\t"

        "multu %[u], %[k] \n\t"
        "lw %[u], 8(%[pa]) \n\t"
        "lw %[t], 12(%[pa]) \n\t"
        "mflo %[r1] \n\t"
        "mfhi %[h] \n\t"

        "multu %[u], %[k] \n\t"
        "addu %[r1], %[r1], %[c] \n\t"
        "sltu %[u], %[r1], %[c] \n\t"
        "addu %[c], %[h], %[u] \n\t"
        "mflo %[r2] \n\t"
        "mfhi %[h] \n\t"

        "multu %[t], %[k] \n\t"
        "addu %[r2], %[r2], %[c] \n\t"
        "sltu %[t], %[r2], %[c] \n\t"
        "addu %[c], %[h], %[t] \n\t"
        "lw %[u], 16(%[pa]) \n\t"
        "mflo %[r3] \n\t"
        "mfhi %[h] \n\t"

        "multu %[u], %[k] \n\t"
        "addu %[r3], %[r3], %[c] \n\t"
        "sltu %[t], %[r3], %[c] \n\t"
        "addu %[c], %[h], %[t] \n\t"
        "lw %[u], 20(%[pa]) \n\t"
        "mflo %[r4] \n\t"
        "mfhi %[h] \n\t"

        "multu %[u], %[k] \n\t"
        "addu %[r4], %[r4], %[c] \n\t"
        "sltu %[t], %[r4], %[c] \n\t"
        "addu %[c], %[h], %[t] \n\t"
        "lw %[u], 24(%[pa]) \n\t"
        "mflo %[r5] \n\t"
        "mfhi %[h] \n\t"

        "multu %[u], %[k] \n\t"
        "addu %[r5], %[r5], %[c] \n\t"
        "sltu %[t], %[r5], %[c] \n\t"
        "addu %[c], %[h], %[t] \n\t"
        "lw %[u], 28(%[pa]) \n\t"
        "mflo %[r6] \n\t"
        "mfhi %[h] \n\t"

        "multu %[u], %[k] \n\t"
        "addu %[r6], %[r6], %[c] \n\t"
        "sltu %[t], %[r6], %[c] \n\t"
        "addu %[c], %[h], %[t] \n\t"
        "mflo %[r7] \n\t"
        "mfhi %[h] \n\t"

        "addu %[r7], %[r7], %[c] \n\t"
        "sltu %[t], %[r7], %[c] \n\t"
        "addu %[c], %[h], %[t] \n\t"

        /* Fold carry * 38 (< 4,623,270) into r0..r7 (public 38 in rt). */
        "mul %[c], %[c], %[c38] \n\t"
        "addu %[r0], %[r0], %[c] \n\t"
        "sltu %[c], %[r0], %[c] \n\t"
        "addu %[r1], %[r1], %[c] \n\t"
        "sltu %[c], %[r1], %[c] \n\t"
        "addu %[r2], %[r2], %[c] \n\t"
        "sltu %[c], %[r2], %[c] \n\t"
        "addu %[r3], %[r3], %[c] \n\t"
        "sltu %[c], %[r3], %[c] \n\t"
        "addu %[r4], %[r4], %[c] \n\t"
        "sltu %[c], %[r4], %[c] \n\t"
        "addu %[r5], %[r5], %[c] \n\t"
        "sltu %[c], %[r5], %[c] \n\t"
        "addu %[r6], %[r6], %[c] \n\t"
        "sltu %[c], %[r6], %[c] \n\t"
        "addu %[r7], %[r7], %[c] \n\t"
        "sltu %[c], %[r7], %[c] \n\t"
        "subu %[c], $0, %[c] \n\t"
        "andi %[c], %[c], 38 \n\t"
        "addu %[r0], %[r0], %[c] \n\t"
        "sw %[r0], 0(%[res]) \n\t"
        "sw %[r1], 4(%[res]) \n\t"
        "sw %[r2], 8(%[res]) \n\t"
        "sw %[r3], 12(%[res]) \n\t"
        "sw %[r4], 16(%[res]) \n\t"
        "sw %[r5], 20(%[res]) \n\t"
        "sw %[r6], 24(%[res]) \n\t"
        "sw %[r7], 28(%[res]) \n\t"
        ".set pop \n\t"
        : [r0] "=&r" (r0), [r1] "=&r" (r1), [r2] "=&r" (r2), [r3] "=&r" (r3),
          [r4] "=&r" (r4), [r5] "=&r" (r5), [r6] "=&r" (r6), [r7] "=&r" (r7),
          [u] "=&r" (u), [c] "=&r" (c), [h] "=&r" (h), [t] "=&r" (t), [c38] "=&r" (c38)
        : [res] "r" (r), [pa] "r" (a), [k] "r" (k)
        : "hi", "lo", "memory"
    );
}
#define fe25519_mul121665(r, a) fe25519_mul_small_mips((r), (a), 121665u)
#define fe25519_mul9(r, a)      fe25519_mul_small_mips((r), (a), 9u)
#define asm_fe25519_mul121665 1
#define asm_fe25519_mul9 1
#endif /* uECC_SUPPORTS_x25519 */

#if (uECC_SUPPORTS_x25519 && !uECC_X25519_PTR_SWAP) || uECC_X25519_COMB || uECC_SUPPORTS_ed25519
#define uECC_MIPS_X25519_CSWAP_STEP(off) \
    "lw %[a0], " #off "(%[pa]) \n\t" \
    "lw %[b0], " #off "(%[pb]) \n\t" \
    "move %[t0], %[a0] \n\t" \
    "movn %[a0], %[b0], %[sw] \n\t" \
    "movn %[b0], %[t0], %[sw] \n\t" \
    "sw %[a0], " #off "(%[pa]) \n\t" \
    "sw %[b0], " #off "(%[pb]) \n\t"

uECC_NOINLINE static void fe25519_cswap(uint32_t *a, uint32_t *b, uint32_t swap) {
    uint32_t a0, b0, t0;
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        uECC_MIPS_X25519_CSWAP_STEP(0)
        uECC_MIPS_X25519_CSWAP_STEP(4)
        uECC_MIPS_X25519_CSWAP_STEP(8)
        uECC_MIPS_X25519_CSWAP_STEP(12)
        uECC_MIPS_X25519_CSWAP_STEP(16)
        uECC_MIPS_X25519_CSWAP_STEP(20)
        uECC_MIPS_X25519_CSWAP_STEP(24)
        uECC_MIPS_X25519_CSWAP_STEP(28)
        ".set pop \n\t"
        : [a0] "=&r" (a0), [b0] "=&r" (b0), [t0] "=&r" (t0)
        : [pa] "r" (a), [pb] "r" (b), [sw] "r" (swap)
        : "memory"
    );
}
#define asm_fe25519_cswap 1
#undef uECC_MIPS_X25519_CSWAP_STEP
#endif /* (uECC_SUPPORTS_x25519 && !uECC_X25519_PTR_SWAP) || uECC_X25519_COMB || uECC_SUPPORTS_ed25519 */

#endif /* uECC_X25519_ASM_HELPERS */

#if uECC_X25519_ASM_ADDSUB
/* Fused sum = a + b, diff = a - b (mod 2^256 - 38): loads a[0..7] and b[0..7] once into
   registers with zero callee-saved stack frame (16 total registers: reuses r7 as temp during
   words 1..6, clobbers pa as temp on word 7, and keeps diff[7] in pb across sum fold). */
#define uECC_MIPS_X25519_AS_STEP(si, off, tmp) \
    "lw %[d], " #off "(%[pa]) \n\t" \
    "lw %[vb], " #off "(%[pb]) \n\t" \
    "addu %[" #si "], %[d], %[c] \n\t" \
    "sltu %[c], %[" #si "], %[c] \n\t" \
    "addu %[" #si "], %[" #si "], %[vb] \n\t" \
    "sltu %[" #tmp "], %[" #si "], %[vb] \n\t" \
    "or %[c], %[c], %[" #tmp "] \n\t" \
    "sltu %[" #tmp "], %[d], %[vb] \n\t" \
    "subu %[d], %[d], %[vb] \n\t" \
    "sltu %[vb], %[d], %[cb] \n\t" \
    "subu %[d], %[d], %[cb] \n\t" \
    "or %[cb], %[" #tmp "], %[vb] \n\t" \
    "sw %[d], " #off "(%[diff]) \n\t"

#define uECC_MIPS_X25519_DIFF_FOLD(off, bw_in, bw_out) \
    "lw %[d], " #off "(%[diff]) \n\t" \
    "sltu %[" #bw_out "], %[d], %[" #bw_in "] \n\t" \
    "subu %[d], %[d], %[" #bw_in "] \n\t" \
    "sw %[d], " #off "(%[diff]) \n\t"

uECC_NOINLINE static void fe25519_addsub(uint32_t *sum,
                                         uint32_t *diff,
                                         const uint32_t *a,
                                         const uint32_t *b_in) {
    uint32_t r0, r1, r2, r3, r4, r5, r6, r7, c, cb, d, vb;
    const uint32_t *pa = a;
    const uint32_t *pb = b_in;
    __asm__ volatile (
        ".set push \n\t"
        ".set noreorder \n\t"
        /* Word 0: single load of a[0], b[0]. */
        "lw %[d], 0(%[pa]) \n\t"
        "lw %[vb], 0(%[pb]) \n\t"
        "addu %[r0], %[d], %[vb] \n\t"
        "sltu %[c], %[r0], %[vb] \n\t"
        "sltu %[cb], %[d], %[vb] \n\t"
        "subu %[d], %[d], %[vb] \n\t"
        "sw %[d], 0(%[diff]) \n\t"
        uECC_MIPS_X25519_AS_STEP(r1, 4, r7)
        uECC_MIPS_X25519_AS_STEP(r2, 8, r7)
        uECC_MIPS_X25519_AS_STEP(r3, 12, r7)
        uECC_MIPS_X25519_AS_STEP(r4, 16, r7)
        uECC_MIPS_X25519_AS_STEP(r5, 20, r7)
        uECC_MIPS_X25519_AS_STEP(r6, 24, r7)
        /* Word 7: pa and pb are dead after lw; keep diff[7] in pb across sum fold. */
        "lw %[d], 28(%[pa]) \n\t"
        "lw %[vb], 28(%[pb]) \n\t"
        "addu %[r7], %[d], %[c] \n\t"
        "sltu %[c], %[r7], %[c] \n\t"
        "addu %[r7], %[r7], %[vb] \n\t"
        "sltu %[pa], %[r7], %[vb] \n\t"
        "or %[c], %[c], %[pa] \n\t"
        "sltu %[pa], %[d], %[vb] \n\t"
        "subu %[d], %[d], %[vb] \n\t"
        "sltu %[vb], %[d], %[cb] \n\t"
        "subu %[pb], %[d], %[cb] \n\t"
        "or %[cb], %[pa], %[vb] \n\t"
        /* Fold sum (in r0..r7) and store to sum. */
        uECC_MIPS_X25519_FOLD_ADD_REGS("sum")
        /* Fold diff (-38 * cb) in place (keep diff[0] in r0 for second fold, diff[7] in pb). */
        "subu %[cb], $0, %[cb] \n\t"
        "andi %[cb], %[cb], 38 \n\t"
        "lw %[r0], 0(%[diff]) \n\t"
        "sltu %[c], %[r0], %[cb] \n\t"
        "subu %[r0], %[r0], %[cb] \n\t"
        uECC_MIPS_X25519_DIFF_FOLD(4, c, vb)
        uECC_MIPS_X25519_DIFF_FOLD(8, vb, c)
        uECC_MIPS_X25519_DIFF_FOLD(12, c, vb)
        uECC_MIPS_X25519_DIFF_FOLD(16, vb, c)
        uECC_MIPS_X25519_DIFF_FOLD(20, c, vb)
        uECC_MIPS_X25519_DIFF_FOLD(24, vb, c)
        "sltu %[vb], %[pb], %[c] \n\t"
        "subu %[pb], %[pb], %[c] \n\t"
        "sw %[pb], 28(%[diff]) \n\t"
        "subu %[vb], $0, %[vb] \n\t"
        "andi %[vb], %[vb], 38 \n\t"
        "subu %[r0], %[r0], %[vb] \n\t"
        "sw %[r0], 0(%[diff]) \n\t"
        ".set pop \n\t"
        : [r0] "=&r" (r0), [r1] "=&r" (r1), [r2] "=&r" (r2), [r3] "=&r" (r3),
          [r4] "=&r" (r4), [r5] "=&r" (r5), [r6] "=&r" (r6), [r7] "=&r" (r7),
          [c] "=&r" (c), [cb] "=&r" (cb), [d] "=&r" (d), [vb] "=&r" (vb),
          [pa] "+&r" (pa), [pb] "+&r" (pb)
        : [sum] "r" (sum), [diff] "r" (diff)
        : "memory"
    );
}
#define asm_fe25519_addsub 1
#undef uECC_MIPS_X25519_AS_STEP
#undef uECC_MIPS_X25519_DIFF_FOLD
#endif /* uECC_X25519_ASM_ADDSUB */

#undef uECC_MIPS_X25519_ADD_STEP
#undef uECC_MIPS_X25519_SUB_STEP
#undef uECC_MIPS_X25519_FOLD_ADD_REGS
#undef uECC_MIPS_X25519_FOLD_SUB_REGS

#endif /* platform dispatch */

#endif /* _UECC_ASM_X25519_PIC_MIPS_H_ */
