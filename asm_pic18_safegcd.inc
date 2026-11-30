/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* PIC18 hardware-multiplier (mulwf) matrix updates for the 14-bit safegcd
   modular inversion (uECC_SAFEGCD == 2; see uECC_vli_modInv in modinv.inc).
   Both functions are strictly constant-time (zero data-dependent branches or
   skips) and use scratch bytes in uECC_pic18_g (overlaying mm_r at L2+, or
   s14_s at L1).

   Layout: de = { d[N], e[N], mod[N] } and fg = { f[N], g[N] } (signed
   14-bit limbs, N = S14_LIMBS_MAX = 19 or 28 with 384-bit curves, stride 38 or
   56 bytes); t = { u, v, q, r }. */

#ifndef _UECC_ASM_PIC18_SAFEGCD_H_
#define _UECC_ASM_PIC18_SAFEGCD_H_

#if uECC_SUPPORTS_384
    #define PIC18_S14_E0 "56"   /* 2 * 28 */
    #define PIC18_S14_M0 "112"  /* 4 * 28 */
#else
    #define PIC18_S14_E0 "38"   /* 2 * 19 */
    #define PIC18_S14_M0 "76"   /* 4 * 19 */
#endif

/* Scratch offsets in uECC_pic18_g (single bank, banked addressing ",b").
   Offsets 8..13 (SAVE0..SAVE2) and 24 (SAVEBSR) are reserved by asm_pic18.inc. */
#define uECC_PIC18_S14_TMP  uECC_PIC18_G(7)
#define uECC_PIC18_S14_CD0  uECC_PIC18_G(14)
#define uECC_PIC18_S14_CD1  uECC_PIC18_G(15)
#define uECC_PIC18_S14_CD2  uECC_PIC18_G(16)
#define uECC_PIC18_S14_CD3  uECC_PIC18_G(17)
#define uECC_PIC18_S14_CE0  uECC_PIC18_G(18)
#define uECC_PIC18_S14_CE1  uECC_PIC18_G(19)
#define uECC_PIC18_S14_CE2  uECC_PIC18_G(20)
#define uECC_PIC18_S14_CE3  uECC_PIC18_G(21)
#define uECC_PIC18_S14_X0   uECC_PIC18_G(22)
#define uECC_PIC18_S14_X1   uECC_PIC18_G(23)
#define uECC_PIC18_S14_Y0   uECC_PIC18_G(25)
#define uECC_PIC18_S14_Y1   uECC_PIC18_G(26)
#define uECC_PIC18_S14_U0   uECC_PIC18_G(27)
#define uECC_PIC18_S14_U1   uECC_PIC18_G(28)
#define uECC_PIC18_S14_V0   uECC_PIC18_G(29)
#define uECC_PIC18_S14_V1   uECC_PIC18_G(30)
#define uECC_PIC18_S14_Q0   uECC_PIC18_G(31)
#define uECC_PIC18_S14_Q1   uECC_PIC18_G(32)
#define uECC_PIC18_S14_R0   uECC_PIC18_G(33)
#define uECC_PIC18_S14_R1   uECC_PIC18_G(34)
#define uECC_PIC18_S14_MD0  uECC_PIC18_G(35)
#define uECC_PIC18_S14_MD1  uECC_PIC18_G(36)
#define uECC_PIC18_S14_ME0  uECC_PIC18_G(37)
#define uECC_PIC18_S14_ME1  uECC_PIC18_G(38)
#define uECC_PIC18_S14_SD   uECC_PIC18_G(39)
#define uECC_PIC18_S14_SE   uECC_PIC18_G(40)

/* Copy a 16-bit banked value (lo:hi) into S14_X0:S14_X1. */
#define uECC_PIC18_S14_SETX(lo, hi) \
    "movf " lo ",w,b \n" \
    "movwf " uECC_PIC18_S14_X0 ",b \n" \
    "movf " hi ",w,b \n" \
    "movwf " uECC_PIC18_S14_X1 ",b \n"

/* Signed 16x16->32 MAC subroutine body: (c3:c2:c1:c0) += (X1:X0) * (Y1:Y0).
   Entry lbl handles signed Y (subtracts X << 16 when Y < 0) and falls through
   into lbl_posy, which handles non-negative Y (e.g. mod[i] in [0, 2^14)). */
#define uECC_PIC18_S14_MAC_SUB(lbl, lbl_posy, c0, c1, c2, c3) \
    lbl ": \n" \
    "rlcf " uECC_PIC18_S14_Y1 ",w,b \n" \
    "movlw 0 \n" \
    "addwfc wreg,w,c \n" \
    "negf wreg,c \n" \
    "movwf " uECC_PIC18_S14_TMP ",b \n" \
    "andwf " uECC_PIC18_S14_X0 ",w,b \n" \
    "subwf " c2 ",f,b \n" \
    "movf " uECC_PIC18_S14_TMP ",w,b \n" \
    "andwf " uECC_PIC18_S14_X1 ",w,b \n" \
    "subwfb " c3 ",f,b \n" \
    lbl_posy ": \n" \
    "movf " uECC_PIC18_S14_X0 ",w,b \n" \
    "mulwf " uECC_PIC18_S14_Y0 ",b \n" \
    "movf prodl,w,c \n" \
    "addwf " c0 ",f,b \n" \
    "movf prodh,w,c \n" \
    "addwfc " c1 ",f,b \n" \
    "movlw 0 \n" \
    "addwfc " c2 ",f,b \n" \
    "addwfc " c3 ",f,b \n" \
    "movf " uECC_PIC18_S14_X1 ",w,b \n" \
    "mulwf " uECC_PIC18_S14_Y0 ",b \n" \
    "movf prodl,w,c \n" \
    "addwf " c1 ",f,b \n" \
    "movf prodh,w,c \n" \
    "addwfc " c2 ",f,b \n" \
    "movlw 0 \n" \
    "addwfc " c3 ",f,b \n" \
    "movf " uECC_PIC18_S14_X0 ",w,b \n" \
    "mulwf " uECC_PIC18_S14_Y1 ",b \n" \
    "movf prodl,w,c \n" \
    "addwf " c1 ",f,b \n" \
    "movf prodh,w,c \n" \
    "addwfc " c2 ",f,b \n" \
    "movlw 0 \n" \
    "addwfc " c3 ",f,b \n" \
    "movf " uECC_PIC18_S14_X1 ",w,b \n" \
    "mulwf " uECC_PIC18_S14_Y1 ",b \n" \
    "movf prodl,w,c \n" \
    "addwf " c2 ",f,b \n" \
    "movf prodh,w,c \n" \
    "addwfc " c3 ",f,b \n" \
    "rlcf " uECC_PIC18_S14_X1 ",w,b \n" \
    "movlw 0 \n" \
    "addwfc wreg,w,c \n" \
    "negf wreg,c \n" \
    "movwf " uECC_PIC18_S14_TMP ",b \n" \
    "andwf " uECC_PIC18_S14_Y0 ",w,b \n" \
    "subwf " c2 ",f,b \n" \
    "movf " uECC_PIC18_S14_TMP ",w,b \n" \
    "andwf " uECC_PIC18_S14_Y1 ",w,b \n" \
    "subwfb " c3 ",f,b \n" \
    uECC_PIC18_RETURN

/* Arithmetic right shift by 14 of (c3:c2:c1:c0), clobbering S14_TMP and S14_X0. */
#define uECC_PIC18_S14_SHR14_SUB(lbl, c0, c1, c2, c3) \
    lbl ": \n" \
    "rlcf " c3 ",w,b \n" \
    "movlw 0 \n" \
    "addwfc wreg,w,c \n" \
    "negf wreg,c \n" \
    "movwf " uECC_PIC18_S14_TMP ",b \n" \
    "movwf " uECC_PIC18_S14_X0 ",b \n" \
    "rlcf " c1 ",f,b \n" \
    "rlcf " c2 ",f,b \n" \
    "rlcf " c3 ",f,b \n" \
    "rlcf " uECC_PIC18_S14_TMP ",f,b \n" \
    "rlcf " c1 ",f,b \n" \
    "rlcf " c2 ",f,b \n" \
    "rlcf " c3 ",f,b \n" \
    "rlcf " uECC_PIC18_S14_TMP ",f,b \n" \
    "movf " c2 ",w,b \n" \
    "movwf " c0 ",b \n" \
    "movf " c3 ",w,b \n" \
    "movwf " c1 ",b \n" \
    "movf " uECC_PIC18_S14_TMP ",w,b \n" \
    "movwf " c2 ",b \n" \
    "movf " uECC_PIC18_S14_X0 ",w,b \n" \
    "movwf " c3 ",b \n" \
    uECC_PIC18_RETURN

/* Load t = { u, v, q, r } (8 bytes) from uECC_PIC18_LEFT into banked scratch. */
#define uECC_PIC18_S14_LOAD_T \
    uECC_PIC18_LOAD_FSR(0, uECC_PIC18_LEFT, uECC_PIC18_LEFT1) \
    "movf postinc0,w,c \n" "movwf " uECC_PIC18_S14_U0 ",b \n" \
    "movf postinc0,w,c \n" "movwf " uECC_PIC18_S14_U1 ",b \n" \
    "movf postinc0,w,c \n" "movwf " uECC_PIC18_S14_V0 ",b \n" \
    "movf postinc0,w,c \n" "movwf " uECC_PIC18_S14_V1 ",b \n" \
    "movf postinc0,w,c \n" "movwf " uECC_PIC18_S14_Q0 ",b \n" \
    "movf postinc0,w,c \n" "movwf " uECC_PIC18_S14_Q1 ",b \n" \
    "movf postinc0,w,c \n" "movwf " uECC_PIC18_S14_R0 ",b \n" \
    "movf indf0,w,c \n"    "movwf " uECC_PIC18_S14_R1 ",b \n"

/* Clear CD0..CD3 and CE0..CE3. */
#define uECC_PIC18_S14_CLEAR_ACC \
    "clrf " uECC_PIC18_S14_CD0 ",b \n" \
    "clrf " uECC_PIC18_S14_CD1 ",b \n" \
    "clrf " uECC_PIC18_S14_CD2 ",b \n" \
    "clrf " uECC_PIC18_S14_CD3 ",b \n" \
    "clrf " uECC_PIC18_S14_CE0 ",b \n" \
    "clrf " uECC_PIC18_S14_CE1 ",b \n" \
    "clrf " uECC_PIC18_S14_CE2 ",b \n" \
    "clrf " uECC_PIC18_S14_CE3 ",b \n"

/* (d, e) = t * (d, e) / 2^14 mod modulus (see s14_update_de in uECC.c).
   de = { d[19], e[19], mod[19] } (stride 38 bytes), t = &t.u, len >= 1. */
static void s14_update_de_asm(int16_t *de, const int16_t *t, uint16_t mod_inv14, uint16_t len) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.result = (uint16_t)de;
    uECC_pic18_g.left = (uint16_t)t;
    uECC_pic18_g.right = mod_inv14;
    uECC_pic18_g.num = (uint8_t)len;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(1)
        uECC_PIC18_SAVE_FSR(2)
        uECC_PIC18_S14_LOAD_T
        /* FSR0 = &d[0], FSR1 = &e[0] (de + 38), FSR2 = &mod[0] (de + 76). */
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movf " uECC_PIC18_RES ",w,b \n"
        "addlw " PIC18_S14_E0 " \n"
        "movwf fsr1l,c \n"
        "movlw 0 \n"
        "addwfc " uECC_PIC18_RES1 ",w,b \n"
        "movwf fsr1h,c \n"
        "movf " uECC_PIC18_RES ",w,b \n"
        "addlw " PIC18_S14_M0 " \n"
        "movwf fsr2l,c \n"
        "movlw 0 \n"
        "addwfc " uECC_PIC18_RES1 ",w,b \n"
        "movwf fsr2h,c \n"
        /* sd = d[len - 1] >> 15 -> SD (0x00 or 0xFF); se = e[len - 1] >> 15 -> SE. */
        "rlncf " uECC_PIC18_NUM ",w,b \n"
        "decf wreg,w,c \n"
        "movwf " uECC_PIC18_S14_TMP ",b \n"
        "movf plusw0,w,c \n"
        "rlcf wreg,w,c \n"
        "movlw 0 \n"
        "addwfc wreg,w,c \n"
        "negf wreg,c \n"
        "movwf " uECC_PIC18_S14_SD ",b \n"
        "movf " uECC_PIC18_S14_TMP ",w,b \n"
        "movf plusw1,w,c \n"
        "rlcf wreg,w,c \n"
        "movlw 0 \n"
        "addwfc wreg,w,c \n"
        "negf wreg,c \n"
        "movwf " uECC_PIC18_S14_SE ",b \n"
        /* md = (u & sd) + (v & se); me = (q & sd) + (r & se). */
        "movf " uECC_PIC18_S14_U0 ",w,b \n"
        "andwf " uECC_PIC18_S14_SD ",w,b \n"
        "movwf " uECC_PIC18_S14_MD0 ",b \n"
        "movf " uECC_PIC18_S14_U1 ",w,b \n"
        "andwf " uECC_PIC18_S14_SD ",w,b \n"
        "movwf " uECC_PIC18_S14_MD1 ",b \n"
        "movf " uECC_PIC18_S14_V0 ",w,b \n"
        "andwf " uECC_PIC18_S14_SE ",w,b \n"
        "addwf " uECC_PIC18_S14_MD0 ",f,b \n"
        "movf " uECC_PIC18_S14_V1 ",w,b \n"
        "andwf " uECC_PIC18_S14_SE ",w,b \n"
        "addwfc " uECC_PIC18_S14_MD1 ",f,b \n"
        "movf " uECC_PIC18_S14_Q0 ",w,b \n"
        "andwf " uECC_PIC18_S14_SD ",w,b \n"
        "movwf " uECC_PIC18_S14_ME0 ",b \n"
        "movf " uECC_PIC18_S14_Q1 ",w,b \n"
        "andwf " uECC_PIC18_S14_SD ",w,b \n"
        "movwf " uECC_PIC18_S14_ME1 ",b \n"
        "movf " uECC_PIC18_S14_R0 ",w,b \n"
        "andwf " uECC_PIC18_S14_SE ",w,b \n"
        "addwf " uECC_PIC18_S14_ME0 ",f,b \n"
        "movf " uECC_PIC18_S14_R1 ",w,b \n"
        "andwf " uECC_PIC18_S14_SE ",w,b \n"
        "addwfc " uECC_PIC18_S14_ME1 ",f,b \n"
        uECC_PIC18_S14_CLEAR_ACC
        /* Limb 0: cd = u * d[0] + v * e[0]; ce = q * d[0] + r * e[0]. */
        "movf indf0,w,c \n"
        "movwf " uECC_PIC18_S14_Y0 ",b \n"
        "movlw 1 \n"
        "movf plusw0,w,c \n"
        "movwf " uECC_PIC18_S14_Y1 ",b \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_U0, uECC_PIC18_S14_U1)
        "call uecc_pic18_s14_mac_cd \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_Q0, uECC_PIC18_S14_Q1)
        "call uecc_pic18_s14_mac_ce \n"
        "movf indf1,w,c \n"
        "movwf " uECC_PIC18_S14_Y0 ",b \n"
        "movlw 1 \n"
        "movf plusw1,w,c \n"
        "movwf " uECC_PIC18_S14_Y1 ",b \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_V0, uECC_PIC18_S14_V1)
        "call uecc_pic18_s14_mac_cd \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_R0, uECC_PIC18_S14_R1)
        "call uecc_pic18_s14_mac_ce \n"
        /* md -= (mod_inv14 * (uint16_t)cd + md) & 0x3FFF. */
        "movf " uECC_PIC18_RIGHT ",w,b \n"
        "mulwf " uECC_PIC18_S14_CD0 ",b \n"
        "movf prodl,w,c \n"
        "movwf " uECC_PIC18_S14_X0 ",b \n"
        "movf prodh,w,c \n"
        "movwf " uECC_PIC18_S14_X1 ",b \n"
        "movf " uECC_PIC18_RIGHT1 ",w,b \n"
        "mulwf " uECC_PIC18_S14_CD0 ",b \n"
        "movf prodl,w,c \n"
        "addwf " uECC_PIC18_S14_X1 ",f,b \n"
        "movf " uECC_PIC18_RIGHT ",w,b \n"
        "mulwf " uECC_PIC18_S14_CD1 ",b \n"
        "movf prodl,w,c \n"
        "addwf " uECC_PIC18_S14_X1 ",f,b \n"
        "movf " uECC_PIC18_S14_MD0 ",w,b \n"
        "addwf " uECC_PIC18_S14_X0 ",f,b \n"
        "movf " uECC_PIC18_S14_MD1 ",w,b \n"
        "addwfc " uECC_PIC18_S14_X1 ",f,b \n"
        "movlw 3fh \n"
        "andwf " uECC_PIC18_S14_X1 ",f,b \n"
        "movf " uECC_PIC18_S14_X0 ",w,b \n"
        "subwf " uECC_PIC18_S14_MD0 ",f,b \n"
        "movf " uECC_PIC18_S14_X1 ",w,b \n"
        "subwfb " uECC_PIC18_S14_MD1 ",f,b \n"
        /* me -= (mod_inv14 * (uint16_t)ce + me) & 0x3FFF. */
        "movf " uECC_PIC18_RIGHT ",w,b \n"
        "mulwf " uECC_PIC18_S14_CE0 ",b \n"
        "movf prodl,w,c \n"
        "movwf " uECC_PIC18_S14_X0 ",b \n"
        "movf prodh,w,c \n"
        "movwf " uECC_PIC18_S14_X1 ",b \n"
        "movf " uECC_PIC18_RIGHT1 ",w,b \n"
        "mulwf " uECC_PIC18_S14_CE0 ",b \n"
        "movf prodl,w,c \n"
        "addwf " uECC_PIC18_S14_X1 ",f,b \n"
        "movf " uECC_PIC18_RIGHT ",w,b \n"
        "mulwf " uECC_PIC18_S14_CE1 ",b \n"
        "movf prodl,w,c \n"
        "addwf " uECC_PIC18_S14_X1 ",f,b \n"
        "movf " uECC_PIC18_S14_ME0 ",w,b \n"
        "addwf " uECC_PIC18_S14_X0 ",f,b \n"
        "movf " uECC_PIC18_S14_ME1 ",w,b \n"
        "addwfc " uECC_PIC18_S14_X1 ",f,b \n"
        "movlw 3fh \n"
        "andwf " uECC_PIC18_S14_X1 ",f,b \n"
        "movf " uECC_PIC18_S14_X0 ",w,b \n"
        "subwf " uECC_PIC18_S14_ME0 ",f,b \n"
        "movf " uECC_PIC18_S14_X1 ",w,b \n"
        "subwfb " uECC_PIC18_S14_ME1 ",f,b \n"
        /* cd += mod[0] * md; ce += mod[0] * me (FSR2 advances to &mod[1]). */
        "movf postinc2,w,c \n"
        "movwf " uECC_PIC18_S14_Y0 ",b \n"
        "movf postinc2,w,c \n"
        "movwf " uECC_PIC18_S14_Y1 ",b \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_MD0, uECC_PIC18_S14_MD1)
        "call uecc_pic18_s14_mac_cd_posy \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_ME0, uECC_PIC18_S14_ME1)
        "call uecc_pic18_s14_mac_ce_posy \n"
        "call uecc_pic18_s14_shr14_cd \n"
        "call uecc_pic18_s14_shr14_ce \n"
        "decf " uECC_PIC18_NUM ",f,b \n"
        "bnz uecc_pic18_s14_de_loop \n"
        "bra uecc_pic18_s14_de_store \n"
        /* Limbs 1..len-1: FSR0 = &d[i-1], FSR1 = &e[i-1], FSR2 = &mod[i]. */
        "uecc_pic18_s14_de_loop: \n"
        "movlw 2 \n"
        "movf plusw0,w,c \n"
        "movwf " uECC_PIC18_S14_Y0 ",b \n"
        "movlw 3 \n"
        "movf plusw0,w,c \n"
        "movwf " uECC_PIC18_S14_Y1 ",b \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_U0, uECC_PIC18_S14_U1)
        "call uecc_pic18_s14_mac_cd \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_Q0, uECC_PIC18_S14_Q1)
        "call uecc_pic18_s14_mac_ce \n"
        "movlw 2 \n"
        "movf plusw1,w,c \n"
        "movwf " uECC_PIC18_S14_Y0 ",b \n"
        "movlw 3 \n"
        "movf plusw1,w,c \n"
        "movwf " uECC_PIC18_S14_Y1 ",b \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_V0, uECC_PIC18_S14_V1)
        "call uecc_pic18_s14_mac_cd \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_R0, uECC_PIC18_S14_R1)
        "call uecc_pic18_s14_mac_ce \n"
        "movf postinc2,w,c \n"
        "movwf " uECC_PIC18_S14_Y0 ",b \n"
        "movf postinc2,w,c \n"
        "movwf " uECC_PIC18_S14_Y1 ",b \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_MD0, uECC_PIC18_S14_MD1)
        "call uecc_pic18_s14_mac_cd_posy \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_ME0, uECC_PIC18_S14_ME1)
        "call uecc_pic18_s14_mac_ce_posy \n"
        /* d[i - 1] = cd & 0x3FFF; e[i - 1] = ce & 0x3FFF (advances FSR0/FSR1). */
        "movf " uECC_PIC18_S14_CD0 ",w,b \n"
        "movwf postinc0,c \n"
        "movf " uECC_PIC18_S14_CD1 ",w,b \n"
        "andlw 3fh \n"
        "movwf postinc0,c \n"
        "movf " uECC_PIC18_S14_CE0 ",w,b \n"
        "movwf postinc1,c \n"
        "movf " uECC_PIC18_S14_CE1 ",w,b \n"
        "andlw 3fh \n"
        "movwf postinc1,c \n"
        "call uecc_pic18_s14_shr14_cd \n"
        "call uecc_pic18_s14_shr14_ce \n"
        "decfsz " uECC_PIC18_NUM ",f,b \n"
        "bra uecc_pic18_s14_de_loop \n"
        "uecc_pic18_s14_de_store: \n"
        "movf " uECC_PIC18_S14_CD0 ",w,b \n"
        "movwf postinc0,c \n"
        "movf " uECC_PIC18_S14_CD1 ",w,b \n"
        "movwf indf0,c \n"
        "movf " uECC_PIC18_S14_CE0 ",w,b \n"
        "movwf postinc1,c \n"
        "movf " uECC_PIC18_S14_CE1 ",w,b \n"
        "movwf indf1,c \n"
        "bra uecc_pic18_s14_de_exit \n"
        /* Shared internal subroutines (called by both s14_update_de_asm and s14_update_fg_asm). */
        uECC_PIC18_S14_MAC_SUB("uecc_pic18_s14_mac_cd", "uecc_pic18_s14_mac_cd_posy",
            uECC_PIC18_S14_CD0, uECC_PIC18_S14_CD1, uECC_PIC18_S14_CD2, uECC_PIC18_S14_CD3)
        uECC_PIC18_S14_MAC_SUB("uecc_pic18_s14_mac_ce", "uecc_pic18_s14_mac_ce_posy",
            uECC_PIC18_S14_CE0, uECC_PIC18_S14_CE1, uECC_PIC18_S14_CE2, uECC_PIC18_S14_CE3)
        uECC_PIC18_S14_SHR14_SUB("uecc_pic18_s14_shr14_cd",
            uECC_PIC18_S14_CD0, uECC_PIC18_S14_CD1, uECC_PIC18_S14_CD2, uECC_PIC18_S14_CD3)
        uECC_PIC18_S14_SHR14_SUB("uecc_pic18_s14_shr14_ce",
            uECC_PIC18_S14_CE0, uECC_PIC18_S14_CE1, uECC_PIC18_S14_CE2, uECC_PIC18_S14_CE3)
        "uecc_pic18_s14_de_exit: \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(1)
        uECC_PIC18_RESTORE_FSR(2)
        uECC_PIC18_LEAVE
    );
}

/* (f, g) = t * (f, g) / 2^14, exact (see s14_update_fg in uECC.c).
   fg = { f[19], g[19] } (stride 38 bytes), t = &t.u, len >= 1. */
static void s14_update_fg_asm(int16_t *fg, const int16_t *t, uint16_t len) {
    __asm(uECC_PIC18_ENTER);
    uECC_pic18_g.result = (uint16_t)fg;
    uECC_pic18_g.left = (uint16_t)t;
    uECC_pic18_g.num = (uint8_t)len;
    uECC_PIC18_USES_REGS();
    __asm(
        uECC_PIC18_BANKSEL
        uECC_PIC18_SAVE_FSR(0)
        uECC_PIC18_SAVE_FSR(1)
        uECC_PIC18_S14_LOAD_T
        /* FSR0 = &f[0], FSR1 = &g[0] (fg + 38). */
        uECC_PIC18_LOAD_FSR(0, uECC_PIC18_RES, uECC_PIC18_RES1)
        "movf " uECC_PIC18_RES ",w,b \n"
        "addlw " PIC18_S14_E0 " \n"
        "movwf fsr1l,c \n"
        "movlw 0 \n"
        "addwfc " uECC_PIC18_RES1 ",w,b \n"
        "movwf fsr1h,c \n"
        uECC_PIC18_S14_CLEAR_ACC
        /* Limb 0: cf = u * f[0] + v * g[0]; cg = q * f[0] + r * g[0]. */
        "movf indf0,w,c \n"
        "movwf " uECC_PIC18_S14_Y0 ",b \n"
        "movlw 1 \n"
        "movf plusw0,w,c \n"
        "movwf " uECC_PIC18_S14_Y1 ",b \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_U0, uECC_PIC18_S14_U1)
        "call uecc_pic18_s14_mac_cd \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_Q0, uECC_PIC18_S14_Q1)
        "call uecc_pic18_s14_mac_ce \n"
        "movf indf1,w,c \n"
        "movwf " uECC_PIC18_S14_Y0 ",b \n"
        "movlw 1 \n"
        "movf plusw1,w,c \n"
        "movwf " uECC_PIC18_S14_Y1 ",b \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_V0, uECC_PIC18_S14_V1)
        "call uecc_pic18_s14_mac_cd \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_R0, uECC_PIC18_S14_R1)
        "call uecc_pic18_s14_mac_ce \n"
        "call uecc_pic18_s14_shr14_cd \n"
        "call uecc_pic18_s14_shr14_ce \n"
        "decf " uECC_PIC18_NUM ",f,b \n"
        "bnz uecc_pic18_s14_fg_loop \n"
        "bra uecc_pic18_s14_fg_store \n"
        /* Limbs 1..len-1. */
        "uecc_pic18_s14_fg_loop: \n"
        "movlw 2 \n"
        "movf plusw0,w,c \n"
        "movwf " uECC_PIC18_S14_Y0 ",b \n"
        "movlw 3 \n"
        "movf plusw0,w,c \n"
        "movwf " uECC_PIC18_S14_Y1 ",b \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_U0, uECC_PIC18_S14_U1)
        "call uecc_pic18_s14_mac_cd \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_Q0, uECC_PIC18_S14_Q1)
        "call uecc_pic18_s14_mac_ce \n"
        "movlw 2 \n"
        "movf plusw1,w,c \n"
        "movwf " uECC_PIC18_S14_Y0 ",b \n"
        "movlw 3 \n"
        "movf plusw1,w,c \n"
        "movwf " uECC_PIC18_S14_Y1 ",b \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_V0, uECC_PIC18_S14_V1)
        "call uecc_pic18_s14_mac_cd \n"
        uECC_PIC18_S14_SETX(uECC_PIC18_S14_R0, uECC_PIC18_S14_R1)
        "call uecc_pic18_s14_mac_ce \n"
        "movf " uECC_PIC18_S14_CD0 ",w,b \n"
        "movwf postinc0,c \n"
        "movf " uECC_PIC18_S14_CD1 ",w,b \n"
        "andlw 3fh \n"
        "movwf postinc0,c \n"
        "movf " uECC_PIC18_S14_CE0 ",w,b \n"
        "movwf postinc1,c \n"
        "movf " uECC_PIC18_S14_CE1 ",w,b \n"
        "andlw 3fh \n"
        "movwf postinc1,c \n"
        "call uecc_pic18_s14_shr14_cd \n"
        "call uecc_pic18_s14_shr14_ce \n"
        "decfsz " uECC_PIC18_NUM ",f,b \n"
        "bra uecc_pic18_s14_fg_loop \n"
        "uecc_pic18_s14_fg_store: \n"
        "movf " uECC_PIC18_S14_CD0 ",w,b \n"
        "movwf postinc0,c \n"
        "movf " uECC_PIC18_S14_CD1 ",w,b \n"
        "movwf indf0,c \n"
        "movf " uECC_PIC18_S14_CE0 ",w,b \n"
        "movwf postinc1,c \n"
        "movf " uECC_PIC18_S14_CE1 ",w,b \n"
        "movwf indf1,c \n"
        uECC_PIC18_RESTORE_FSR(0)
        uECC_PIC18_RESTORE_FSR(1)
        uECC_PIC18_LEAVE
    );
}

#undef uECC_PIC18_S14_TMP
#undef uECC_PIC18_S14_CD0
#undef uECC_PIC18_S14_CD1
#undef uECC_PIC18_S14_CD2
#undef uECC_PIC18_S14_CD3
#undef uECC_PIC18_S14_CE0
#undef uECC_PIC18_S14_CE1
#undef uECC_PIC18_S14_CE2
#undef uECC_PIC18_S14_CE3
#undef uECC_PIC18_S14_X0
#undef uECC_PIC18_S14_X1
#undef uECC_PIC18_S14_Y0
#undef uECC_PIC18_S14_Y1
#undef uECC_PIC18_S14_U0
#undef uECC_PIC18_S14_U1
#undef uECC_PIC18_S14_V0
#undef uECC_PIC18_S14_V1
#undef uECC_PIC18_S14_Q0
#undef uECC_PIC18_S14_Q1
#undef uECC_PIC18_S14_R0
#undef uECC_PIC18_S14_R1
#undef uECC_PIC18_S14_MD0
#undef uECC_PIC18_S14_MD1
#undef uECC_PIC18_S14_ME0
#undef uECC_PIC18_S14_ME1
#undef uECC_PIC18_S14_SD
#undef uECC_PIC18_S14_SE
#undef uECC_PIC18_S14_SETX
#undef uECC_PIC18_S14_MAC_SUB
#undef uECC_PIC18_S14_SHR14_SUB
#undef uECC_PIC18_S14_LOAD_T
#undef uECC_PIC18_S14_CLEAR_ACC
#undef PIC18_S14_E0
#undef PIC18_S14_M0
#define asm_s14_update 1

#endif /* _UECC_ASM_PIC18_SAFEGCD_H_ */
