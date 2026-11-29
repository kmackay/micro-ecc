/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_ASM_X25519_8_16_H_
#define _UECC_ASM_X25519_8_16_H_

/* ============================================================================
   AVR F_{2^255-19} assembly kernels (ATmega / hardware MUL + MOVW)
   ============================================================================ */

#if (uECC_PLATFORM == uECC_avr) && uECC_X25519_ASM_FE && \
    defined(__AVR_HAVE_MUL__) && defined(__AVR_HAVE_MOVW__)

#if uECC_X25519_ASM_HELPERS

/* fe25519_add(r, a, b): r = (a + b) mod (2^256 - 38), constant time, aliasing-safe.
   Single-pass pre-fold: decomposes a[31] + b[31] = rem + 128*q (rem <= 127, q <= 3),
   adds fold = 19*q <= 57 at byte 0 alongside a + b in 7-byte dual-carry chunks, and adds
   both carry-outs (<= 2) into rem (<= 129 < 256). Eliminates the second pass completely. */
#define FE25519_AVR_ADD_CHUNK7(BASE) \
    "ld  r18, X+ \n\t"               \
    "ld  r19, X+ \n\t"               \
    "ld  r20, X+ \n\t"               \
    "ld  r21, X+ \n\t"               \
    "ld  r22, X+ \n\t"               \
    "ld  r23, X+ \n\t"               \
    "ld  r24, X+ \n\t"               \
    "lsr r25 \n\t"                   \
    "adc r18, r1 \n\t"               \
    "adc r19, r1 \n\t"               \
    "adc r20, r1 \n\t"               \
    "adc r21, r1 \n\t"               \
    "adc r22, r1 \n\t"               \
    "adc r23, r1 \n\t"               \
    "adc r24, r1 \n\t"               \
    "rol r25 \n\t"                   \
    "lsl r25 \n\t"                   \
    "ldd r0, Y+" #BASE " \n\t"       \
    "adc r18, r0 \n\t"               \
    "std Z+" #BASE ", r18 \n\t"      \
    "ldd r0, Y+" #BASE "+1 \n\t"     \
    "adc r19, r0 \n\t"               \
    "std Z+" #BASE "+1, r19 \n\t"    \
    "ldd r0, Y+" #BASE "+2 \n\t"     \
    "adc r20, r0 \n\t"               \
    "std Z+" #BASE "+2, r20 \n\t"    \
    "ldd r0, Y+" #BASE "+3 \n\t"     \
    "adc r21, r0 \n\t"               \
    "std Z+" #BASE "+3, r21 \n\t"    \
    "ldd r0, Y+" #BASE "+4 \n\t"     \
    "adc r22, r0 \n\t"               \
    "std Z+" #BASE "+4, r22 \n\t"    \
    "ldd r0, Y+" #BASE "+5 \n\t"     \
    "adc r23, r0 \n\t"               \
    "std Z+" #BASE "+5, r23 \n\t"    \
    "ldd r0, Y+" #BASE "+6 \n\t"     \
    "adc r24, r0 \n\t"               \
    "std Z+" #BASE "+6, r24 \n\t"    \
    "ror r25 \n\t"

uECC_NOINLINE static void fe25519_add(uint8_t *r, const uint8_t *a, const uint8_t *b) {
    const uint8_t *pa = a;
    register const uint8_t *y_ptr __asm__("r28") = b;
    __asm__ volatile (
        /* Pre-fold top byte: a[31] + b[31] = rem (<= 127) + 128*q (q <= 3). */
        "adiw r26, 31 \n\t"
        "ld  r18, X \n\t"
        "sbiw r26, 31 \n\t"
        "ldd r0, Y+31 \n\t"
        "add r18, r0 \n\t"
        "mov r0, r1 \n\t"
        "rol r0 \n\t"
        "lsl r18 \n\t"
        "rol r0 \n\t"
        "lsr r18 \n\t"
        "std Z+31, r18 \n\t"
        "ldi r19, 19 \n\t"
        "mul r0, r19 \n\t"         /* r0 = 19*q <= 57, r1 = 0 */
        /* Chunk 0 (bytes 0..6): r25 packs bit 0 = c_fold, bit 7 = c_add. */
        "ld  r18, X+ \n\t"
        "ld  r19, X+ \n\t"
        "ld  r20, X+ \n\t"
        "ld  r21, X+ \n\t"
        "ld  r22, X+ \n\t"
        "ld  r23, X+ \n\t"
        "ld  r24, X+ \n\t"
        "add r18, r0 \n\t"
        "adc r19, r1 \n\t"
        "adc r20, r1 \n\t"
        "adc r21, r1 \n\t"
        "adc r22, r1 \n\t"
        "adc r23, r1 \n\t"
        "adc r24, r1 \n\t"
        "ldi r25, 0 \n\t"
        "rol r25 \n\t"
        "lsl r25 \n\t"
        "ld  r0, Y \n\t"
        "add r18, r0 \n\t"
        "st  Z, r18 \n\t"
        "ldd r0, Y+1 \n\t"
        "adc r19, r0 \n\t"
        "std Z+1, r19 \n\t"
        "ldd r0, Y+2 \n\t"
        "adc r20, r0 \n\t"
        "std Z+2, r20 \n\t"
        "ldd r0, Y+3 \n\t"
        "adc r21, r0 \n\t"
        "std Z+3, r21 \n\t"
        "ldd r0, Y+4 \n\t"
        "adc r22, r0 \n\t"
        "std Z+4, r22 \n\t"
        "ldd r0, Y+5 \n\t"
        "adc r23, r0 \n\t"
        "std Z+5, r23 \n\t"
        "ldd r0, Y+6 \n\t"
        "adc r24, r0 \n\t"
        "std Z+6, r24 \n\t"
        "ror r25 \n\t"
        /* Chunks 1..3 (bytes 7..27). */
        FE25519_AVR_ADD_CHUNK7(7)
        FE25519_AVR_ADD_CHUNK7(14)
        FE25519_AVR_ADD_CHUNK7(21)
        /* Final chunk (bytes 28..30) + carry-outs into rem (<= 129 < 256). */
        "ld  r18, X+ \n\t"
        "ld  r19, X+ \n\t"
        "ld  r20, X \n\t"
        "lsr r25 \n\t"
        "adc r18, r1 \n\t"
        "adc r19, r1 \n\t"
        "adc r20, r1 \n\t"
        "ldd r21, Z+31 \n\t"
        "adc r21, r1 \n\t"
        "lsl r25 \n\t"
        "lsl r25 \n\t"
        "ldd r0, Y+28 \n\t"
        "adc r18, r0 \n\t"
        "std Z+28, r18 \n\t"
        "ldd r0, Y+29 \n\t"
        "adc r19, r0 \n\t"
        "std Z+29, r19 \n\t"
        "ldd r0, Y+30 \n\t"
        "adc r20, r0 \n\t"
        "std Z+30, r20 \n\t"
        "adc r21, r1 \n\t"
        "std Z+31, r21 \n\t"
        : "+x" (pa)
        : "r" (y_ptr), "z" (r)
        : "r0", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "cc", "memory"
    );
}
#undef FE25519_AVR_ADD_CHUNK7
#define asm_fe25519_add 1

/* fe25519_sub(r, a, b): r = (a - b) mod (2^256 - 38), constant time, aliasing-safe.
   Single-pass pre-fold: writes a[31] - b[31] = rem - 128*q with rem in [128, 255] and
   q in {0..3}, subtracts fold = 19*q <= 57 alongside a - b in 7-byte dual-borrow chunks,
   and subtracts both borrow-outs (<= 2) from rem (result in [126, 255], zero underflow). */
#define FE25519_AVR_SUB_CHUNK7(BASE) \
    "ld  r18, X+ \n\t"               \
    "ld  r19, X+ \n\t"               \
    "ld  r20, X+ \n\t"               \
    "ld  r21, X+ \n\t"               \
    "ld  r22, X+ \n\t"               \
    "ld  r23, X+ \n\t"               \
    "ld  r24, X+ \n\t"               \
    "lsr r25 \n\t"                   \
    "sbc r18, r1 \n\t"               \
    "sbc r19, r1 \n\t"               \
    "sbc r20, r1 \n\t"               \
    "sbc r21, r1 \n\t"               \
    "sbc r22, r1 \n\t"               \
    "sbc r23, r1 \n\t"               \
    "sbc r24, r1 \n\t"               \
    "rol r25 \n\t"                   \
    "lsl r25 \n\t"                   \
    "ldd r0, Y+" #BASE " \n\t"       \
    "sbc r18, r0 \n\t"               \
    "std Z+" #BASE ", r18 \n\t"      \
    "ldd r0, Y+" #BASE "+1 \n\t"     \
    "sbc r19, r0 \n\t"               \
    "std Z+" #BASE "+1, r19 \n\t"    \
    "ldd r0, Y+" #BASE "+2 \n\t"     \
    "sbc r20, r0 \n\t"               \
    "std Z+" #BASE "+2, r20 \n\t"    \
    "ldd r0, Y+" #BASE "+3 \n\t"     \
    "sbc r21, r0 \n\t"               \
    "std Z+" #BASE "+3, r21 \n\t"    \
    "ldd r0, Y+" #BASE "+4 \n\t"     \
    "sbc r22, r0 \n\t"               \
    "std Z+" #BASE "+4, r22 \n\t"    \
    "ldd r0, Y+" #BASE "+5 \n\t"     \
    "sbc r23, r0 \n\t"               \
    "std Z+" #BASE "+5, r23 \n\t"    \
    "ldd r0, Y+" #BASE "+6 \n\t"     \
    "sbc r24, r0 \n\t"               \
    "std Z+" #BASE "+6, r24 \n\t"    \
    "ror r25 \n\t"

uECC_NOINLINE static void fe25519_sub(uint8_t *r, const uint8_t *a, const uint8_t *b) {
    const uint8_t *pa = a;
    register const uint8_t *y_ptr __asm__("r28") = b;
    __asm__ volatile (
        /* Pre-fold top byte: rem in [128, 255], q = 2*bw + !b7 in {0..3}. */
        "adiw r26, 31 \n\t"
        "ld  r18, X \n\t"
        "sbiw r26, 31 \n\t"
        "ldd r0, Y+31 \n\t"
        "sub r18, r0 \n\t"
        "mov r0, r1 \n\t"
        "rol r0 \n\t"
        "lsl r18 \n\t"
        "rol r0 \n\t"
        "sec \n\t"
        "ror r18 \n\t"
        "std Z+31, r18 \n\t"
        "ldi r19, 1 \n\t"
        "eor r0, r19 \n\t"
        "ldi r19, 19 \n\t"
        "mul r0, r19 \n\t"         /* r0 = 19*q <= 57, r1 = 0 */
        /* Chunk 0 (bytes 0..6): r25 packs bit 0 = bw_fold, bit 7 = bw_sub. */
        "ld  r18, X+ \n\t"
        "ld  r19, X+ \n\t"
        "ld  r20, X+ \n\t"
        "ld  r21, X+ \n\t"
        "ld  r22, X+ \n\t"
        "ld  r23, X+ \n\t"
        "ld  r24, X+ \n\t"
        "sub r18, r0 \n\t"
        "sbc r19, r1 \n\t"
        "sbc r20, r1 \n\t"
        "sbc r21, r1 \n\t"
        "sbc r22, r1 \n\t"
        "sbc r23, r1 \n\t"
        "sbc r24, r1 \n\t"
        "ldi r25, 0 \n\t"
        "rol r25 \n\t"
        "lsl r25 \n\t"
        "ld  r0, Y \n\t"
        "sub r18, r0 \n\t"
        "st  Z, r18 \n\t"
        "ldd r0, Y+1 \n\t"
        "sbc r19, r0 \n\t"
        "std Z+1, r19 \n\t"
        "ldd r0, Y+2 \n\t"
        "sbc r20, r0 \n\t"
        "std Z+2, r20 \n\t"
        "ldd r0, Y+3 \n\t"
        "sbc r21, r0 \n\t"
        "std Z+3, r21 \n\t"
        "ldd r0, Y+4 \n\t"
        "sbc r22, r0 \n\t"
        "std Z+4, r22 \n\t"
        "ldd r0, Y+5 \n\t"
        "sbc r23, r0 \n\t"
        "std Z+5, r23 \n\t"
        "ldd r0, Y+6 \n\t"
        "sbc r24, r0 \n\t"
        "std Z+6, r24 \n\t"
        "ror r25 \n\t"
        /* Chunks 1..3 (bytes 7..27). */
        FE25519_AVR_SUB_CHUNK7(7)
        FE25519_AVR_SUB_CHUNK7(14)
        FE25519_AVR_SUB_CHUNK7(21)
        /* Final chunk (bytes 28..30) + borrow-outs from rem (in [126, 255]). */
        "ld  r18, X+ \n\t"
        "ld  r19, X+ \n\t"
        "ld  r20, X \n\t"
        "lsr r25 \n\t"
        "sbc r18, r1 \n\t"
        "sbc r19, r1 \n\t"
        "sbc r20, r1 \n\t"
        "ldd r21, Z+31 \n\t"
        "sbc r21, r1 \n\t"
        "lsl r25 \n\t"
        "lsl r25 \n\t"
        "ldd r0, Y+28 \n\t"
        "sbc r18, r0 \n\t"
        "std Z+28, r18 \n\t"
        "ldd r0, Y+29 \n\t"
        "sbc r19, r0 \n\t"
        "std Z+29, r19 \n\t"
        "ldd r0, Y+30 \n\t"
        "sbc r20, r0 \n\t"
        "std Z+30, r20 \n\t"
        "sbc r21, r1 \n\t"
        "std Z+31, r21 \n\t"
        : "+x" (pa)
        : "r" (y_ptr), "z" (r)
        : "r0", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "cc", "memory"
    );
}
#undef FE25519_AVR_SUB_CHUNK7
#define asm_fe25519_sub 1

#if uECC_SUPPORTS_x25519
/* fe25519_mul121665(r, a): r = (121665 * a) mod (2^256 - 38), constant time, aliasing-safe.
   Single-pass pre-fold of top 3 bytes a[29..31]: computes (a[29..31]*121665) = rem[29..31] +
   u * 2^23 (rem[31] <= 127, u <= 0x03B681), initializes bytes 0..28 with carry = 19*u <= 0x468B93,
   then adds the 17-bit carry out of byte 28 (<= 0x01DB40) into rem[29..31] (<= 0x81DB3F < 2^24).
   Zero callee-saved registers and no second pass. */
#define FE25519_AVR_M121665_STEP(C0, C1, C2) \
    "ld  r24, Z+ \n\t"       \
    "mul r24, r22 \n\t"      \
    "add " C0 ", r0 \n\t"    \
    "adc " C1 ", r1 \n\t"    \
    "adc " C2 ", r25 \n\t"   \
    "st  X+, " C0 " \n\t"    \
    "mul r24, r23 \n\t"      \
    "add " C1 ", r0 \n\t"    \
    "adc " C2 ", r1 \n\t"    \
    "add " C2 ", r24 \n\t"   \
    "mov " C0 ", r25 \n\t"   \
    "adc " C0 ", r25 \n\t"

uECC_NOINLINE static void fe25519_mul121665(uint8_t *r, const uint8_t *a) {
    uint8_t *pr = r;
    const uint8_t *pa = a;
    __asm__ volatile (
        "ldi r22, 0x41 \n\t"
        "ldi r23, 0xDB \n\t"
        "mov r25, r1 \n\t"
        /* Pre-step bytes 29..31: read a[29..31] via Z+29..31, write rem[29..31] to X+29..31. */
        "adiw r26, 29 \n\t"
        /* Byte 29 (c = 0) -> rem29 stored, carry (r19, r20, r18). */
        "ldd r24, Z+29 \n\t"
        "mul r24, r22 \n\t"
        "st  X+, r0 \n\t"
        "mov r19, r1 \n\t"
        "mul r24, r23 \n\t"
        "add r19, r0 \n\t"
        "mov r20, r1 \n\t"
        "adc r20, r24 \n\t"
        "mov r18, r25 \n\t"
        "adc r18, r25 \n\t"
        /* Byte 30 -> rem30 stored, carry (r20, r18, r19). */
        "ldd r24, Z+30 \n\t"
        "mul r24, r22 \n\t"
        "add r19, r0 \n\t"
        "adc r20, r1 \n\t"
        "adc r18, r25 \n\t"
        "st  X+, r19 \n\t"
        "mul r24, r23 \n\t"
        "add r20, r0 \n\t"
        "adc r18, r1 \n\t"
        "add r18, r24 \n\t"
        "mov r19, r25 \n\t"
        "adc r19, r25 \n\t"
        /* Byte 31 -> rem31 in r20, carry in (r24, r19, r18). */
        "ldd r24, Z+31 \n\t"
        "mul r24, r22 \n\t"
        "add r20, r0 \n\t"
        "adc r18, r1 \n\t"
        "adc r19, r25 \n\t"
        "mul r24, r23 \n\t"
        "add r18, r0 \n\t"
        "adc r19, r1 \n\t"
        "add r19, r24 \n\t"
        "mov r24, r25 \n\t"
        "adc r24, r25 \n\t"
        /* Peel bit 7 of rem31 -> u = (r24, r19, r18) <= 0x03B681, store rem31 & 0x7F. */
        "lsl r20 \n\t"
        "rol r18 \n\t"
        "rol r19 \n\t"
        "rol r24 \n\t"
        "lsr r20 \n\t"
        "st  X, r20 \n\t"
        "sbiw r26, 31 \n\t"
        /* fold = 19 * u <= 0x468B93 -> initial carry (c0=r18, c1=r19, c2=r20). */
        "ldi r22, 19 \n\t"
        "mul r18, r22 \n\t"
        "mov r18, r0 \n\t"
        "mov r21, r1 \n\t"
        "mul r19, r22 \n\t"
        "add r21, r0 \n\t"
        "mov r20, r1 \n\t"
        "adc r20, r25 \n\t"
        "mov r19, r21 \n\t"
        "mul r24, r22 \n\t"
        "add r20, r0 \n\t"
        "ldi r22, 0x41 \n\t"
        /* Byte 0 (c2 = r20 <= 0x46, so include carry out of r20 + hi(v*0xDB)). */
        "ld  r24, Z+ \n\t"
        "mul r24, r22 \n\t"
        "add r18, r0 \n\t"
        "adc r19, r1 \n\t"
        "adc r20, r25 \n\t"
        "st  X+, r18 \n\t"
        "mul r24, r23 \n\t"
        "mov r18, r25 \n\t"
        "add r19, r0 \n\t"
        "adc r20, r1 \n\t"
        "adc r18, r25 \n\t"
        "add r20, r24 \n\t"
        "adc r18, r25 \n\t"
        /* Bytes 1..27: 9 x 3-byte steps rotating (r19, r20, r18), c2 <= 2 -> no overflow. */
        "ldi r21, 9 \n\t"
        "1: \n\t"
        FE25519_AVR_M121665_STEP("r19", "r20", "r18")
        FE25519_AVR_M121665_STEP("r20", "r18", "r19")
        FE25519_AVR_M121665_STEP("r18", "r19", "r20")
        "dec r21 \n\t"
        "brne 1b \n\t"
        /* Byte 28 -> carry (c0=r20, c1=r18, c2=r19) <= 0x01DB40. */
        FE25519_AVR_M121665_STEP("r19", "r20", "r18")
        /* Add 17-bit carry into rem[29..31] (<= 0x81DB3F < 2^24, zero carry out). */
        "ld  r0, X \n\t"
        "add r0, r20 \n\t"
        "st  X+, r0 \n\t"
        "ld  r0, X \n\t"
        "adc r0, r18 \n\t"
        "st  X+, r0 \n\t"
        "ld  r0, X \n\t"
        "adc r0, r19 \n\t"
        "st  X, r0 \n\t"
        "clr r1 \n\t"
        : "+x" (pr), "+z" (pa)
        :
        : "r0", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "cc", "memory"
    );
}
#undef FE25519_AVR_M121665_STEP
#define asm_fe25519_mul121665 1

#if !uECC_X25519_COMB
/* fe25519_mul9(r, a): r = (9 * a) mod (2^256 - 38), constant time, aliasing-safe.
   Single-pass pre-fold of a[31]*9 = rem + 128*q (rem <= 127, q <= 17): starts byte 0
   with fold = 19*q <= 323 and adds carry out of byte 30 (<= 9) to rem (<= 136 < 256).
   Zero callee-saved registers and no second pass. */
uECC_NOINLINE static void fe25519_mul9(uint8_t *r, const uint8_t *a) {
    uint8_t *pr = r;
    const uint8_t *pa = a;
    __asm__ volatile (
        "ldi r25, 9 \n\t"
        "mov r24, r1 \n\t"
        /* Pre-fold a[31]*9: r18 = rem <= 127, (r21:r20) = 19*q <= 323. */
        "ldd r22, Z+31 \n\t"
        "mul r22, r25 \n\t"
        "lsl r0 \n\t"
        "rol r1 \n\t"
        "lsr r0 \n\t"
        "mov r18, r0 \n\t"
        "ldi r20, 19 \n\t"
        "mul r1, r20 \n\t"
        "mov r20, r0 \n\t"
        "mov r21, r1 \n\t"
        /* Byte 0: 9*a[0] + f_lo, carry += f_hi (r23 <= 10). */
        "ld  r22, Z+ \n\t"
        "mul r22, r25 \n\t"
        "add r0, r20 \n\t"
        "mov r23, r1 \n\t"
        "adc r23, r21 \n\t"
        "st  X+, r0 \n\t"
        /* Bytes 1..30 (9 cycles/byte). */
        ".rept 30 \n\t"
        "ld  r22, Z+ \n\t"
        "mul r22, r25 \n\t"
        "add r0, r23 \n\t"
        "mov r23, r1 \n\t"
        "adc r23, r24 \n\t"
        "st  X+, r0 \n\t"
        ".endr \n\t"
        /* Byte 31: rem (<= 127) + carry (<= 9) <= 136 < 256. */
        "add r18, r23 \n\t"
        "st  X, r18 \n\t"
        "clr r1 \n\t"
        : "+x" (pr), "+z" (pa)
        :
        : "r0", "r18", "r20", "r21", "r22", "r23", "r24", "r25", "cc", "memory"
    );
}
#define asm_fe25519_mul9 1
#endif /* !uECC_X25519_COMB */
#endif /* uECC_SUPPORTS_x25519 */

#if (uECC_SUPPORTS_x25519 && !uECC_X25519_PTR_SWAP) || uECC_X25519_COMB || uECC_SUPPORTS_ed25519
/* fe25519_cswap(a, b, swap): constant-time 32-byte conditional swap, zero callee-saved regs. */
uECC_NOINLINE static void fe25519_cswap(uint8_t *a, uint8_t *b, uint8_t swap) {
    uint8_t *pa = a;
    uint8_t *pb = b;
    uint8_t mask = swap;
    __asm__ volatile (
        "neg %[m] \n\t"
        ".rept 32 \n\t"
        "ld  r18, Z \n\t"
        "ld  r19, X \n\t"
        "mov r0, r18 \n\t"
        "eor r0, r19 \n\t"
        "and r0, %[m] \n\t"
        "eor r18, r0 \n\t"
        "eor r19, r0 \n\t"
        "st  Z+, r18 \n\t"
        "st  X+, r19 \n\t"
        ".endr \n\t"
        : "+z" (pa), "+x" (pb), [m] "+r" (mask)
        :
        : "r0", "r18", "r19", "cc", "memory"
    );
}
#define asm_fe25519_cswap 1
#endif /* !uECC_X25519_PTR_SWAP || uECC_X25519_COMB */

#endif /* uECC_X25519_ASM_HELPERS */

#if uECC_X25519_ASM_ADDSUB

/* fe25519_addsub(sum, diff, a, b): computes sum = a+b and diff = a-b mod (2^256-38)
   in a single load/store pass over all 4 arrays (no second pass). Contract: sum != diff
   and neither aliases a or b. Pre-folds a[31]+/-b[31] into rem_sum (r10) and rem_diff (r11),
   then processes bytes 0..30 in 4-byte zig-zag chunks with dual carries in r16/r17. */
#define FE25519_AVR_ADDSUB_LOAD(OFF) \
    "ldd r18, Z+" #OFF " \n\t"      \
    "ldd r19, Z+" #OFF "+1 \n\t"    \
    "ldd r20, Z+" #OFF "+2 \n\t"    \
    "ldd r21, Z+" #OFF "+3 \n\t"    \
    "movw r12, r18 \n\t"            \
    "movw r14, r20 \n\t"            \
    "ldd r22, Y+" #OFF " \n\t"      \
    "ldd r23, Y+" #OFF "+1 \n\t"    \
    "ldd r24, Y+" #OFF "+2 \n\t"    \
    "ldd r25, Y+" #OFF "+3 \n\t"

#define FE25519_AVR_ADDSUB_ARITH \
    "lsr r16 \n\t"              \
    "adc r18, r1 \n\t"          \
    "adc r19, r1 \n\t"          \
    "adc r20, r1 \n\t"          \
    "adc r21, r1 \n\t"          \
    "rol r16 \n\t"              \
    "lsl r16 \n\t"              \
    "adc r18, r22 \n\t"         \
    "adc r19, r23 \n\t"         \
    "adc r20, r24 \n\t"         \
    "adc r21, r25 \n\t"         \
    "ror r16 \n\t"              \
    "lsr r17 \n\t"              \
    "sbc r12, r1 \n\t"          \
    "sbc r13, r1 \n\t"          \
    "sbc r14, r1 \n\t"          \
    "sbc r15, r1 \n\t"          \
    "rol r17 \n\t"              \
    "lsl r17 \n\t"              \
    "sbc r12, r22 \n\t"         \
    "sbc r13, r23 \n\t"         \
    "sbc r14, r24 \n\t"         \
    "sbc r15, r25 \n\t"         \
    "ror r17 \n\t"

#define FE25519_AVR_ADDSUB_ST_SUM \
    "st X+, r18 \n\t"            \
    "st X+, r19 \n\t"            \
    "st X+, r20 \n\t"            \
    "st X+, r21 \n\t"

#define FE25519_AVR_ADDSUB_ST_DIFF \
    "st X+, r12 \n\t"             \
    "st X+, r13 \n\t"             \
    "st X+, r14 \n\t"             \
    "st X+, r15 \n\t"

#define FE25519_AVR_ADDSUB_SWAP \
    "movw r22, r26 \n\t"        \
    "movw r26, %[dp] \n\t"      \
    "movw %[dp], r22 \n\t"

uECC_NOINLINE static void fe25519_addsub(uint8_t *sum,
                                         uint8_t *diff,
                                         const uint8_t *a,
                                         const uint8_t *b) {
    uint8_t *ps = sum;
    register uint8_t *pd __asm__("r8") = diff;
    register const uint8_t *y_ptr __asm__("r28") = b;
    __asm__ volatile (
        /* Pre-fold top byte a[31] +/- b[31] -> rem_sum in r10, rem_diff in r11,
           fold_sum in r16, fold_diff in r17 (r1 stays 0). */
        "ldd r18, Z+31 \n\t"
        "ldd r22, Y+31 \n\t"
        "mov r19, r18 \n\t"
        "add r19, r22 \n\t"
        "mov r0, r1 \n\t"
        "rol r0 \n\t"
        "lsl r19 \n\t"
        "rol r0 \n\t"
        "lsr r19 \n\t"
        "mov r10, r19 \n\t"
        "ldi r23, 19 \n\t"
        "mul r0, r23 \n\t"
        "mov r16, r0 \n\t"         /* fold_sum */
        "sub r18, r22 \n\t"
        "mov r0, r1 \n\t"
        "rol r0 \n\t"
        "lsl r18 \n\t"
        "rol r0 \n\t"
        "sec \n\t"
        "ror r18 \n\t"
        "mov r11, r18 \n\t"        /* rem_diff */
        "ldi r24, 1 \n\t"
        "eor r0, r24 \n\t"
        "mul r0, r23 \n\t"
        "mov r17, r0 \n\t"         /* fold_diff, r1 = 0 */
        /* Chunk 0 (bytes 0..3): X = sum, dp = diff -> store sum, swap, store diff. */
        "ld  r18, Z \n\t"
        "ldd r19, Z+1 \n\t"
        "ldd r20, Z+2 \n\t"
        "ldd r21, Z+3 \n\t"
        "movw r12, r18 \n\t"
        "movw r14, r20 \n\t"
        "ld  r22, Y \n\t"
        "ldd r23, Y+1 \n\t"
        "ldd r24, Y+2 \n\t"
        "ldd r25, Y+3 \n\t"
        "add r18, r16 \n\t"
        "adc r19, r1 \n\t"
        "adc r20, r1 \n\t"
        "adc r21, r1 \n\t"
        "ldi r16, 0 \n\t"
        "rol r16 \n\t"
        "lsl r16 \n\t"
        "add r18, r22 \n\t"
        "adc r19, r23 \n\t"
        "adc r20, r24 \n\t"
        "adc r21, r25 \n\t"
        "ror r16 \n\t"
        "sub r12, r17 \n\t"
        "sbc r13, r1 \n\t"
        "sbc r14, r1 \n\t"
        "sbc r15, r1 \n\t"
        "ldi r17, 0 \n\t"
        "rol r17 \n\t"
        "lsl r17 \n\t"
        "sub r12, r22 \n\t"
        "sbc r13, r23 \n\t"
        "sbc r14, r24 \n\t"
        "sbc r15, r25 \n\t"
        "ror r17 \n\t"
        FE25519_AVR_ADDSUB_ST_SUM
        FE25519_AVR_ADDSUB_SWAP
        FE25519_AVR_ADDSUB_ST_DIFF
        /* Chunks 1..6 (bytes 4..27). */
        FE25519_AVR_ADDSUB_LOAD(4)
        FE25519_AVR_ADDSUB_ARITH
        FE25519_AVR_ADDSUB_ST_DIFF
        FE25519_AVR_ADDSUB_SWAP
        FE25519_AVR_ADDSUB_ST_SUM
        FE25519_AVR_ADDSUB_LOAD(8)
        FE25519_AVR_ADDSUB_ARITH
        FE25519_AVR_ADDSUB_ST_SUM
        FE25519_AVR_ADDSUB_SWAP
        FE25519_AVR_ADDSUB_ST_DIFF
        FE25519_AVR_ADDSUB_LOAD(12)
        FE25519_AVR_ADDSUB_ARITH
        FE25519_AVR_ADDSUB_ST_DIFF
        FE25519_AVR_ADDSUB_SWAP
        FE25519_AVR_ADDSUB_ST_SUM
        FE25519_AVR_ADDSUB_LOAD(16)
        FE25519_AVR_ADDSUB_ARITH
        FE25519_AVR_ADDSUB_ST_SUM
        FE25519_AVR_ADDSUB_SWAP
        FE25519_AVR_ADDSUB_ST_DIFF
        FE25519_AVR_ADDSUB_LOAD(20)
        FE25519_AVR_ADDSUB_ARITH
        FE25519_AVR_ADDSUB_ST_DIFF
        FE25519_AVR_ADDSUB_SWAP
        FE25519_AVR_ADDSUB_ST_SUM
        FE25519_AVR_ADDSUB_LOAD(24)
        FE25519_AVR_ADDSUB_ARITH
        FE25519_AVR_ADDSUB_ST_SUM
        FE25519_AVR_ADDSUB_SWAP
        FE25519_AVR_ADDSUB_ST_DIFF
        /* Final chunk (bytes 28..30) + top byte rem_sum (r10) / rem_diff (r11).
           X = diff + 28, dp = sum + 28. */
        "ldd r18, Z+28 \n\t"
        "ldd r19, Z+29 \n\t"
        "ldd r20, Z+30 \n\t"
        "movw r12, r18 \n\t"
        "mov r14, r20 \n\t"
        "ldd r22, Y+28 \n\t"
        "ldd r23, Y+29 \n\t"
        "ldd r24, Y+30 \n\t"
        "lsr r16 \n\t"
        "adc r18, r1 \n\t"
        "adc r19, r1 \n\t"
        "adc r20, r1 \n\t"
        "adc r10, r1 \n\t"
        "lsl r16 \n\t"
        "lsl r16 \n\t"
        "adc r18, r22 \n\t"
        "adc r19, r23 \n\t"
        "adc r20, r24 \n\t"
        "adc r10, r1 \n\t"
        "lsr r17 \n\t"
        "sbc r12, r1 \n\t"
        "sbc r13, r1 \n\t"
        "sbc r14, r1 \n\t"
        "sbc r11, r1 \n\t"
        "lsl r17 \n\t"
        "lsl r17 \n\t"
        "sbc r12, r22 \n\t"
        "sbc r13, r23 \n\t"
        "sbc r14, r24 \n\t"
        "sbc r11, r1 \n\t"
        "st  X+, r12 \n\t"
        "st  X+, r13 \n\t"
        "st  X+, r14 \n\t"
        "st  X, r11 \n\t"
        "movw r26, %[dp] \n\t"
        "st  X+, r18 \n\t"
        "st  X+, r19 \n\t"
        "st  X+, r20 \n\t"
        "st  X, r10 \n\t"
        : "+x" (ps), [dp] "+r" (pd)
        : "z" (a), "r" (y_ptr)
        : "r0", "r10", "r11", "r12", "r13", "r14", "r15", "r16", "r17",
          "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "cc", "memory"
    );
}
#undef FE25519_AVR_ADDSUB_LOAD
#undef FE25519_AVR_ADDSUB_ARITH
#undef FE25519_AVR_ADDSUB_ST_SUM
#undef FE25519_AVR_ADDSUB_ST_DIFF
#undef FE25519_AVR_ADDSUB_SWAP
#define asm_fe25519_addsub 1

#endif /* uECC_X25519_ASM_ADDSUB */

#if uECC_X25519_FUSED_MUL

/* Unrolled single-pass fe25519_reduce512(result, product): result = (lo + 38*hi) mod (2^256 - 38).
   Pre-folds lo[31] + 38*hi[31] = rem + 128*q (rem <= 127, q <= 77) -> fold = 19*q <= 1463,
   runs bytes 0..30 unrolled in one pass, and adds carry out of byte 30 (<= 39) to rem
   (<= 166 < 256). Zero callee-saved registers, no second pass, aliasing-safe for result == product. */
uECC_NOINLINE static void fe25519_reduce512(uint8_t *result, uint8_t *product) {
    uint8_t *pr = result;
    __asm__ volatile (
        "mov r21, r1 \n\t"
        "ldi r22, 38 \n\t"
        /* Pre-fold byte 31: rem (<= 127) -> r23, fold = 19*q <= 1463 -> (r24:r20). */
        "ldd r19, Z+63 \n\t"
        "mul r19, r22 \n\t"
        "ldd r18, Z+31 \n\t"
        "add r18, r0 \n\t"
        "adc r1, r21 \n\t"
        "lsl r18 \n\t"
        "rol r1 \n\t"
        "lsr r18 \n\t"
        "mov r23, r18 \n\t"
        "ldi r19, 19 \n\t"
        "mul r1, r19 \n\t"
        "mov r20, r0 \n\t"
        "mov r24, r1 \n\t"
        /* Byte 0: lo[0] + 38*hi[0] + f_lo, carry += f_hi (r20 <= 44). */
        "ldd r19, Z+32 \n\t"
        "mul r19, r22 \n\t"
        "ld  r18, Z \n\t"
        "add r18, r20 \n\t"
        "adc r1, r21 \n\t"
        "add r18, r0 \n\t"
        "adc r1, r24 \n\t"
        "mov r20, r1 \n\t"
        "st  X+, r18 \n\t"
        /* Bytes 1..30 unrolled (13 cycles/byte). */
        ".set _i, 1 \n\t"
        ".rept 30 \n\t"
        "ldd r19, Z+32+_i \n\t"
        "mul r19, r22 \n\t"
        "ldd r18, Z+_i \n\t"
        "add r18, r20 \n\t"
        "adc r1, r21 \n\t"
        "add r18, r0 \n\t"
        "adc r1, r21 \n\t"
        "mov r20, r1 \n\t"
        "st  X+, r18 \n\t"
        ".set _i, _i + 1 \n\t"
        ".endr \n\t"
        /* Byte 31: rem (<= 127) + carry (<= 39) <= 166 < 256. */
        "add r23, r20 \n\t"
        "st  X, r23 \n\t"
        "clr r1 \n\t"
        : "+x" (pr)
        : "z" (product)
        : "r0", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "cc", "memory"
    );
}
#define asm_fe25519_reduce512 1

#endif /* uECC_X25519_FUSED_MUL */


/* ============================================================================
   MSP430 / MSP430X F_{2^255-19} assembly kernels (small and -mlarge models,
   uECC_MSP430_HWMULT = 32, 16, and 0)
   ============================================================================ */

#elif (uECC_PLATFORM == uECC_msp430) && uECC_X25519_ASM_FE && defined(uECC_MSP430_ADDA)

#if uECC_MSP430_LARGE
    #define FE25519_MSP430_PUSHM "pushm.a"
    #define FE25519_MSP430_POPM  "popm.a"
#else
    #define FE25519_MSP430_PUSHM "pushm.w"
    #define FE25519_MSP430_POPM  "popm.w"
#endif

#define uECC_MSP430_RES0_IMM  "#((" uECC_MSP430_STR(uECC_MSP430_MPY_BASE) ")+0x24)"
#define uECC_MSP430_RESLO_IMM "#((" uECC_MSP430_STR(uECC_MSP430_MPY_BASE) ")+10)"

#if uECC_X25519_ASM_HELPERS

/* fe25519_add(r, a, b): r = (a + b) mod (2^256 - 38), constant time, aliasing-safe.
   Single-pass pre-fold of a[15] + b[15] = rem (<= 0x7FFF) + 2^15 * q (q <= 3):
   processes words 0..14 in three 5-word dual-carry chunks and adds both carry-outs
   into rem (r5 <= 0x8001 < 2^16). Works for all HWMULT modes, small and -mlarge. */
#define FE25519_MSP_ADD_CHUNK5(OFF) \
    "mov @r13+, r6 \n\t"            \
    "mov @r13+, r7 \n\t"            \
    "mov @r13+, r8 \n\t"            \
    "mov @r13+, r9 \n\t"            \
    "mov @r13+, r10 \n\t"           \
    "rra r11 \n\t"                  \
    "adc r6 \n\t"                   \
    "adc r7 \n\t"                   \
    "adc r8 \n\t"                   \
    "adc r9 \n\t"                   \
    "adc r10 \n\t"                  \
    "rlc r11 \n\t"                  \
    "rra r15 \n\t"                  \
    "addc @r14+, r6 \n\t"           \
    "mov r6, " #OFF "(r12) \n\t"    \
    "addc @r14+, r7 \n\t"           \
    "mov r7, " #OFF "+2(r12) \n\t"  \
    "addc @r14+, r8 \n\t"           \
    "mov r8, " #OFF "+4(r12) \n\t"  \
    "addc @r14+, r9 \n\t"           \
    "mov r9, " #OFF "+6(r12) \n\t"  \
    "addc @r14+, r10 \n\t"          \
    "mov r10, " #OFF "+8(r12) \n\t" \
    "rlc r15 \n\t"

uECC_NOINLINE static void fe25519_add(uint16_t *r, const uint16_t *a, const uint16_t *b) {
    register uint16_t *r12 __asm__("r12") = r;
    register const uint16_t *r13 __asm__("r13") = a;
    register const uint16_t *r14 __asm__("r14") = b;
    __asm__ volatile (
#if uECC_MSP430_CPUX
        FE25519_MSP430_PUSHM " #6, r10 \n\t"
#else
        "push r5 \n\t" "push r6 \n\t" "push r7 \n\t"
        "push r8 \n\t" "push r9 \n\t" "push r10 \n\t"
#endif
        /* Pre-fold top word: a[15] + b[15] = rem (r5 <= 0x7FFF) + 2^15 * q (q <= 3). */
        "mov 30(r13), r5 \n\t"
        "add 30(r14), r5 \n\t"
        "mov #0, r11 \n\t"
        "rlc r11 \n\t"
        "rla r5 \n\t"
        "rlc r11 \n\t"
        "clrc \n\t"
        "rrc r5 \n\t"
        /* r11 = 19 * q = q + 2*q + 16*q <= 57. */
        "mov r11, r15 \n\t"
        "rla r15 \n\t"
        "add r15, r11 \n\t"
        "rla r15 \n\t"
        "rla r15 \n\t"
        "rla r15 \n\t"
        "add r15, r11 \n\t"
        /* Chunk 0 (words 0..4). */
        "mov @r13+, r6 \n\t"
        "mov @r13+, r7 \n\t"
        "mov @r13+, r8 \n\t"
        "mov @r13+, r9 \n\t"
        "mov @r13+, r10 \n\t"
        "add r11, r6 \n\t"
        "adc r7 \n\t"
        "adc r8 \n\t"
        "adc r9 \n\t"
        "adc r10 \n\t"
        "mov #0, r11 \n\t"
        "rlc r11 \n\t"
        "add @r14+, r6 \n\t"
        "mov r6, 0(r12) \n\t"
        "addc @r14+, r7 \n\t"
        "mov r7, 2(r12) \n\t"
        "addc @r14+, r8 \n\t"
        "mov r8, 4(r12) \n\t"
        "addc @r14+, r9 \n\t"
        "mov r9, 6(r12) \n\t"
        "addc @r14+, r10 \n\t"
        "mov r10, 8(r12) \n\t"
        "mov #0, r15 \n\t"
        "rlc r15 \n\t"
        /* Chunk 1 (words 5..9). */
        FE25519_MSP_ADD_CHUNK5(10)
        /* Chunk 2 (words 10..14) + carry-outs into r5 (rem <= 0x8001). */
        "mov @r13+, r6 \n\t"
        "mov @r13+, r7 \n\t"
        "mov @r13+, r8 \n\t"
        "mov @r13+, r9 \n\t"
        "mov @r13+, r10 \n\t"
        "rra r11 \n\t"
        "adc r6 \n\t"
        "adc r7 \n\t"
        "adc r8 \n\t"
        "adc r9 \n\t"
        "adc r10 \n\t"
        "adc r5 \n\t"
        "rra r15 \n\t"
        "addc @r14+, r6 \n\t"
        "mov r6, 20(r12) \n\t"
        "addc @r14+, r7 \n\t"
        "mov r7, 22(r12) \n\t"
        "addc @r14+, r8 \n\t"
        "mov r8, 24(r12) \n\t"
        "addc @r14+, r9 \n\t"
        "mov r9, 26(r12) \n\t"
        "addc @r14+, r10 \n\t"
        "mov r10, 28(r12) \n\t"
        "adc r5 \n\t"
        "mov r5, 30(r12) \n\t"
#if uECC_MSP430_CPUX
        FE25519_MSP430_POPM " #6, r10 \n\t"
#else
        "pop r10 \n\t" "pop r9 \n\t" "pop r8 \n\t"
        "pop r7 \n\t" "pop r6 \n\t" "pop r5 \n\t"
#endif
        : "+r" (r12), "+r" (r13), "+r" (r14)
        :
        : "r11", "r15", "cc", "memory"
    );
}
#undef FE25519_MSP_ADD_CHUNK5
#define asm_fe25519_add 1

/* fe25519_sub(r, a, b): r = (a - b) mod (2^256 - 38), constant time, aliasing-safe.
   Single-pass pre-fold of a[15] - b[15] = rem (r5 in [0x8000, 0xFFFF]) - 2^15 * q
   (q = 2*bw + !b15 in {0..3}): subtracts 19*q and b in three 5-word dual-borrow chunks
   and subtracts both borrow-outs from r5 (result in [0x7FFE, 0xFFFF]). Note MSP430 C = !borrow. */
#define FE25519_MSP_SUB_CHUNK5(OFF) \
    "mov @r13+, r6 \n\t"            \
    "mov @r13+, r7 \n\t"            \
    "mov @r13+, r8 \n\t"            \
    "mov @r13+, r9 \n\t"            \
    "mov @r13+, r10 \n\t"           \
    "rra r11 \n\t"                  \
    "sbc r6 \n\t"                   \
    "sbc r7 \n\t"                   \
    "sbc r8 \n\t"                   \
    "sbc r9 \n\t"                   \
    "sbc r10 \n\t"                  \
    "rlc r11 \n\t"                  \
    "rra r15 \n\t"                  \
    "subc @r14+, r6 \n\t"           \
    "mov r6, " #OFF "(r12) \n\t"    \
    "subc @r14+, r7 \n\t"           \
    "mov r7, " #OFF "+2(r12) \n\t"  \
    "subc @r14+, r8 \n\t"           \
    "mov r8, " #OFF "+4(r12) \n\t"  \
    "subc @r14+, r9 \n\t"           \
    "mov r9, " #OFF "+6(r12) \n\t"  \
    "subc @r14+, r10 \n\t"          \
    "mov r10, " #OFF "+8(r12) \n\t" \
    "rlc r15 \n\t"

uECC_NOINLINE static void fe25519_sub(uint16_t *r, const uint16_t *a, const uint16_t *b) {
    register uint16_t *r12 __asm__("r12") = r;
    register const uint16_t *r13 __asm__("r13") = a;
    register const uint16_t *r14 __asm__("r14") = b;
    __asm__ volatile (
#if uECC_MSP430_CPUX
        FE25519_MSP430_PUSHM " #6, r10 \n\t"
#else
        "push r5 \n\t" "push r6 \n\t" "push r7 \n\t"
        "push r8 \n\t" "push r9 \n\t" "push r10 \n\t"
#endif
        /* Pre-fold top word: C = !bw; q = (2*(!bw) + b15) ^ 3 = 2*bw + !b15 in {0..3}. */
        "mov 30(r13), r5 \n\t"
        "sub 30(r14), r5 \n\t"
        "mov #0, r11 \n\t"
        "rlc r11 \n\t"
        "rla r5 \n\t"
        "rlc r11 \n\t"
        "setc \n\t"
        "rrc r5 \n\t"
        "xor #3, r11 \n\t"
        /* r11 = 19 * q <= 57. */
        "mov r11, r15 \n\t"
        "rla r15 \n\t"
        "add r15, r11 \n\t"
        "rla r15 \n\t"
        "rla r15 \n\t"
        "rla r15 \n\t"
        "add r15, r11 \n\t"
        /* Chunk 0 (words 0..4). */
        "mov @r13+, r6 \n\t"
        "mov @r13+, r7 \n\t"
        "mov @r13+, r8 \n\t"
        "mov @r13+, r9 \n\t"
        "mov @r13+, r10 \n\t"
        "sub r11, r6 \n\t"
        "sbc r7 \n\t"
        "sbc r8 \n\t"
        "sbc r9 \n\t"
        "sbc r10 \n\t"
        "mov #0, r11 \n\t"
        "rlc r11 \n\t"
        "sub @r14+, r6 \n\t"
        "mov r6, 0(r12) \n\t"
        "subc @r14+, r7 \n\t"
        "mov r7, 2(r12) \n\t"
        "subc @r14+, r8 \n\t"
        "mov r8, 4(r12) \n\t"
        "subc @r14+, r9 \n\t"
        "mov r9, 6(r12) \n\t"
        "subc @r14+, r10 \n\t"
        "mov r10, 8(r12) \n\t"
        "mov #0, r15 \n\t"
        "rlc r15 \n\t"
        /* Chunk 1 (words 5..9). */
        FE25519_MSP_SUB_CHUNK5(10)
        /* Chunk 2 (words 10..14) + borrow-outs from r5 (result in [0x7FFE, 0xFFFF]). */
        "mov @r13+, r6 \n\t"
        "mov @r13+, r7 \n\t"
        "mov @r13+, r8 \n\t"
        "mov @r13+, r9 \n\t"
        "mov @r13+, r10 \n\t"
        "rra r11 \n\t"
        "sbc r6 \n\t"
        "sbc r7 \n\t"
        "sbc r8 \n\t"
        "sbc r9 \n\t"
        "sbc r10 \n\t"
        "sbc r5 \n\t"
        "rra r15 \n\t"
        "subc @r14+, r6 \n\t"
        "mov r6, 20(r12) \n\t"
        "subc @r14+, r7 \n\t"
        "mov r7, 22(r12) \n\t"
        "subc @r14+, r8 \n\t"
        "mov r8, 24(r12) \n\t"
        "subc @r14+, r9 \n\t"
        "mov r9, 26(r12) \n\t"
        "subc @r14+, r10 \n\t"
        "mov r10, 28(r12) \n\t"
        "sbc r5 \n\t"
        "mov r5, 30(r12) \n\t"
#if uECC_MSP430_CPUX
        FE25519_MSP430_POPM " #6, r10 \n\t"
#else
        "pop r10 \n\t" "pop r9 \n\t" "pop r8 \n\t"
        "pop r7 \n\t" "pop r6 \n\t" "pop r5 \n\t"
#endif
        : "+r" (r12), "+r" (r13), "+r" (r14)
        :
        : "r11", "r15", "cc", "memory"
    );
}
#undef FE25519_MSP_SUB_CHUNK5
#define asm_fe25519_sub 1

#if (uECC_SUPPORTS_x25519 && !uECC_X25519_PTR_SWAP) || uECC_X25519_COMB || uECC_SUPPORTS_ed25519
/* fe25519_cswap(a, b, swap): constant-time 16-word conditional swap, zero callee-saved regs. */
uECC_NOINLINE static void fe25519_cswap(uint16_t *a, uint16_t *b, uint16_t swap) {
    register uint16_t *r12 __asm__("r12") = a;
    register uint16_t *r13 __asm__("r13") = b;
    register uint16_t r14 __asm__("r14") = swap;
    __asm__ volatile (
        "inv r14 \n\t"
        "inc r14 \n\t"
        ".rept 16 \n\t"
        "mov @r12+, r15 \n\t"
        "mov @r13+, r11 \n\t"
        "xor r15, r11 \n\t"
        "and r14, r11 \n\t"
        "xor r11, r15 \n\t"
        "mov r15, -2(r12) \n\t"
        "xor r11, -2(r13) \n\t"
        ".endr \n\t"
        : "+r" (r12), "+r" (r13), "+r" (r14)
        :
        : "r11", "r15", "cc", "memory"
    );
}
#define asm_fe25519_cswap 1
#endif /* !uECC_X25519_PTR_SWAP || uECC_X25519_COMB */

#if uECC_SUPPORTS_x25519
/* fe25519_mul121665(r, a): r = (121665 * a) mod (2^256 - 38), constant time, aliasing-safe. */
#if (uECC_MSP430_HWMULT == 32)
/* MPY32: single-pass pre-fold of top 32-bit limb a_32[7] * 0x01DB41, then 7 x 32-bit MPY32
   limbs using r15 = &RES0 auto-increment streaming (zero nops, zero --mpy-check violations). */
uECC_NOINLINE static void fe25519_mul121665(uint16_t *r, const uint16_t *a) {
    register uint16_t *r12 __asm__("r12") = r;
    register const uint16_t *r13 __asm__("r13") = a;
    __asm__ volatile (
        uECC_MSP430_PUSH("r10")
        uECC_MSP430_DINT
        "mov " uECC_MSP430_RES0_IMM ", r15 \n\t"
        "mov #0xDB41, " uECC_MSP430_MPY32L " \n\t"
        "mov #1, " uECC_MSP430_MPY32H " \n\t"
        /* Pre-fold top 32-bit word (28(r13), 30(r13)): t1 = t0 + 5; rdy=[t0+3, t1+3, t1+5, t1+6]. */
        "mov 28(r13), " uECC_MSP430_OP2L " \n\t"
        "mov 30(r13), " uECC_MSP430_OP2H " \n\t"
        "mov @r15+, 28(r12) \n\t"       /* 4 cyc: reads RES0 at t1+2 >= t0+3, ends t1+4 */
        "mov @r15+, r10 \n\t"           /* 2 cyc: reads RES1 at t1+6 >= t1+3, ends t1+6 */
        "mov @r15+, r11 \n\t"           /* 2 cyc: reads RES2 at t1+8 >= t1+5, ends t1+8 */
        "mov @r15+, r14 \n\t"           /* 2 cyc: reads RES3 at t1+10 >= t1+6, ends t1+10 */
        /* Peel bit 31 of r10 (rem_hi <= 0x7FFF) -> u = (r14:r11) <= 0x03B681. */
        "rla r10 \n\t"
        "rlc r11 \n\t"
        "rlc r14 \n\t"
        "clrc \n\t"
        "rrc r10 \n\t"
        "mov r10, 30(r12) \n\t"
        /* Shift-add fold = 19 * (r14:r11) = u + 2*u + 16*u <= 0x468B93 (keeps MPY32 = 121665!). */
        "mov r11, r10 \n\t"
        "mov r14, r15 \n\t"             /* temporarily borrow r15 for u_hi */
        "rla r10 \n\t"
        "rlc r15 \n\t"
        "add r10, r11 \n\t"
        "addc r15, r14 \n\t"
        "rla r10 \n\t"
        "rlc r15 \n\t"
        "rla r10 \n\t"
        "rlc r15 \n\t"
        "rla r10 \n\t"
        "rlc r15 \n\t"
        "add r10, r11 \n\t"
        "addc r15, r14 \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r15 \n\t"
        /* 7 x 32-bit limbs (words 0..13): 23 cycles per 32-bit limb, 0 nops. */
        ".set _o, 0 \n\t"
        ".rept 7 \n\t"
        "mov @r13+, " uECC_MSP430_OP2L " \n\t"
        "mov @r13+, " uECC_MSP430_OP2H " \n\t"
        "add @r15+, r11 \n\t"           /* reads RES0 at t1+2 >= t0+3 */
        "mov r11, _o(r12) \n\t"
        "addc @r15+, r14 \n\t"          /* reads RES1 at t1+7 >= t1+4 */
        "mov r14, _o+2(r12) \n\t"
        "mov @r15+, r11 \n\t"           /* reads RES2 at t1+12 >= t1+6 */
        "adc r11 \n\t"
        "mov @r15+, r14 \n\t"           /* reads RES3 at t1+15 >= t1+7 (RES2 <= 0xDB40 -> no carry) */
        "sub #8, r15 \n\t"
        ".set _o, _o + 4 \n\t"
        ".endr \n\t"
        /* Add 17-bit carry (r14:r11 <= 0x01DB40) into rem at 28..30(r12) (zero carry out). */
        "add r11, 28(r12) \n\t"
        "addc r14, 30(r12) \n\t"
        uECC_MSP430_RINT
        uECC_MSP430_POP("r10")
        : "+r" (r12), "+r" (r13)
        :
        : "r11", "r14", "r15", "cc", "memory"
    );
}
#define asm_fe25519_mul121665 1

#elif (uECC_MSP430_HWMULT == 16)
/* MPY16: single-pass pre-fold of top 2 words a[14..15] * 121665, then 14 x 16-bit MPY16
   words using r10 = &RESLO streaming (safe for both classic MPY16 and CPUX MPY32-in-16). */
#define FE25519_MSP_M121665_16_PAIR(OFF) \
    "mov @r13+, r15 \n\t"                \
    "mov r15, " uECC_MSP430_OP2 " \n\t"  \
    uECC_MSP430_MPY16_GAP "\n\t"         \
    "mov #0, r9 \n\t"                    \
    "add @r10+, r11 \n\t"                \
    "mov r11, " #OFF "(r12) \n\t"        \
    "addc @r10+, r14 \n\t"               \
    "adc r9 \n\t"                        \
    "add r15, r14 \n\t"                  \
    "adc r9 \n\t"                        \
    "sub #4, r10 \n\t"                   \
    "mov @r13+, r15 \n\t"                \
    "mov r15, " uECC_MSP430_OP2 " \n\t"  \
    uECC_MSP430_MPY16_GAP "\n\t"         \
    "mov #0, r11 \n\t"                   \
    "add @r10+, r14 \n\t"                \
    "mov r14, " #OFF "+2(r12) \n\t"      \
    "addc @r10+, r9 \n\t"                \
    "adc r11 \n\t"                       \
    "add r15, r9 \n\t"                   \
    "adc r11 \n\t"                       \
    "sub #4, r10 \n\t"                   \
    "mov r9, r14 \n\t" /* wait - avoid this mov by 3-reg rotation! handled below */

/* Actually use clean 2-word rotation with (r11, r14, r9) -> zero extra mov! */
#undef FE25519_MSP_M121665_16_PAIR
#define FE25519_MSP_M121665_16_STEP(C0, C1, C2, OFF) \
    "mov @r13+, r15 \n\t"                            \
    "mov r15, " uECC_MSP430_OP2 " \n\t"              \
    uECC_MSP430_MPY16_GAP "\n\t"                     \
    "mov #0, " C2 " \n\t"                            \
    "add @r10+, " C0 " \n\t"                         \
    "mov " C0 ", " #OFF "(r12) \n\t"                 \
    "addc @r10+, " C1 " \n\t"                        \
    "adc " C2 " \n\t"                                \
    "add r15, " C1 " \n\t"                           \
    "adc " C2 " \n\t"                                \
    "sub #4, r10 \n\t"

uECC_NOINLINE static void fe25519_mul121665(uint16_t *r, const uint16_t *a) {
    register uint16_t *r12 __asm__("r12") = r;
    register const uint16_t *r13 __asm__("r13") = a;
    __asm__ volatile (
#if uECC_MSP430_CPUX
        FE25519_MSP430_PUSHM " #2, r10 \n\t"
#else
        "push r9 \n\t" "push r10 \n\t"
#endif
        uECC_MSP430_DINT
        "mov " uECC_MSP430_RESLO_IMM ", r10 \n\t"
        "mov #0xDB41, " uECC_MSP430_MPY " \n\t"
        /* Pre-fold a[14] and a[15]. */
        "mov 28(r13), r15 \n\t"
        "mov r15, " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_MPY16_GAP "\n\t"
        "mov #0, r14 \n\t"              /* 1 cyc gap so @r10+ reads at t+3 */
        "mov @r10+, 28(r12) \n\t"       /* rem14 */
        "mov @r10+, r11 \n\t"           /* hi(a14*0xDB41) */
        "add r15, r11 \n\t"
        "adc r14 \n\t"                  /* carry (r14:r11) <= 0x1DB40 */
        "sub #4, r10 \n\t"
        "mov 30(r13), r15 \n\t"
        "mov r15, " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_MPY16_GAP "\n\t"
        "mov #0, r9 \n\t"
        "add @r10+, r11 \n\t"           /* rem15 in r11 */
        "addc @r10+, r14 \n\t"
        "adc r9 \n\t"
        "add r15, r14 \n\t"
        "adc r9 \n\t"                   /* carry (r9:r14) <= 0x1DB40 */
        "sub #4, r10 \n\t"
        /* Peel bit 15 of rem15 (r11) -> u = (r9:r14) <= 0x03B681, store rem15 & 0x7FFF. */
        "rla r11 \n\t"
        "rlc r14 \n\t"
        "rlc r9 \n\t"
        "clrc \n\t"
        "rrc r11 \n\t"
        "mov r11, 30(r12) \n\t"
        /* Shift-add fold = 19 * (r9:r14) -> (r14:r11) = (c1:c0), c1 <= 0x46. */
        "mov r14, r11 \n\t"
        "mov r9, r15 \n\t"              /* (r15:r14) = copy of u */
        "rla r14 \n\t"
        "rlc r15 \n\t"
        "add r14, r11 \n\t"
        "addc r15, r9 \n\t"
        "rla r14 \n\t"
        "rlc r15 \n\t"
        "rla r14 \n\t"
        "rlc r15 \n\t"
        "rla r14 \n\t"
        "rlc r15 \n\t"
        "add r14, r11 \n\t"
        "addc r15, r9 \n\t"
        "mov r9, r14 \n\t"              /* initial carry (c0=r11, c1=r14 <= 0x46) */
        /* 14 words (0..13) rotating (r11, r14, r9) with zero extra movs. */
        FE25519_MSP_M121665_16_STEP("r11", "r14", "r9",  0)
        FE25519_MSP_M121665_16_STEP("r14", "r9",  "r11", 2)
        FE25519_MSP_M121665_16_STEP("r9",  "r11", "r14", 4)
        FE25519_MSP_M121665_16_STEP("r11", "r14", "r9",  6)
        FE25519_MSP_M121665_16_STEP("r14", "r9",  "r11", 8)
        FE25519_MSP_M121665_16_STEP("r9",  "r11", "r14", 10)
        FE25519_MSP_M121665_16_STEP("r11", "r14", "r9",  12)
        FE25519_MSP_M121665_16_STEP("r14", "r9",  "r11", 14)
        FE25519_MSP_M121665_16_STEP("r9",  "r11", "r14", 16)
        FE25519_MSP_M121665_16_STEP("r11", "r14", "r9",  18)
        FE25519_MSP_M121665_16_STEP("r14", "r9",  "r11", 20)
        FE25519_MSP_M121665_16_STEP("r9",  "r11", "r14", 22)
        FE25519_MSP_M121665_16_STEP("r11", "r14", "r9",  24)
        FE25519_MSP_M121665_16_STEP("r14", "r9",  "r11", 26)
        /* Now carry is (c0=r9, c1=r11 <= 1): add into rem14..15 at 28..30(r12). */
        "add r9, 28(r12) \n\t"
        "addc r11, 30(r12) \n\t"
        uECC_MSP430_RINT
#if uECC_MSP430_CPUX
        FE25519_MSP430_POPM " #2, r10 \n\t"
#else
        "pop r10 \n\t" "pop r9 \n\t"
#endif
        : "+r" (r12), "+r" (r13)
        :
        : "r11", "r14", "r15", "cc", "memory"
    );
}
#undef FE25519_MSP_M121665_16_STEP
#define asm_fe25519_mul121665 1

#else /* uECC_MSP430_HWMULT == 0: constant-time shift-add 121665 = 2^17 - 9407 (aliasing-safe) */
uECC_NOINLINE static void fe25519_mul121665(uint16_t *r, const uint16_t *a) {
    register uint16_t *r12 __asm__("r12") = r;
    register const uint16_t *r13 __asm__("r13") = a;
    __asm__ volatile (
#if uECC_MSP430_CPUX
        FE25519_MSP430_PUSHM " #6, r10 \n\t"
#else
        "push r5 \n\t" "push r6 \n\t" "push r7 \n\t"
        "push r8 \n\t" "push r9 \n\t" "push r10 \n\t"
#endif
        /* Loop 16 words: (r14:r11) = carry (init 0), r10 = counter (16). */
        "mov #0, r11 \n\t"
        "mov #0, r14 \n\t"
        "mov #16, r10 \n\t"
        "1: \n\t"
        "mov @r13+, r5 \n\t"            /* w = a[i] */
        /* Compute (r7:r6) = 64 * w = (w << 8) >> 2. */
        "mov r5, r6 \n\t"
        "swpb r6 \n\t"
        "mov r6, r7 \n\t"
        "and #0x00FF, r7 \n\t"
        "bic #0x00FF, r6 \n\t"
        "clrc \n\t" "rrc r7 \n\t" "rrc r6 \n\t"
        "clrc \n\t" "rrc r7 \n\t" "rrc r6 \n\t"
        /* (r9:r8) = 9407 * w = (64 + 128 + 1024 + 8192 - 1) * w. */
        "mov r6, r8 \n\t"
        "mov r7, r9 \n\t"
        "rla r6 \n\t" "rlc r7 \n\t"
        "add r6, r8 \n\t" "addc r7, r9 \n\t"
        "rla r6 \n\t" "rlc r7 \n\t"
        "rla r6 \n\t" "rlc r7 \n\t"
        "rla r6 \n\t" "rlc r7 \n\t"
        "add r6, r8 \n\t" "addc r7, r9 \n\t"
        "rla r6 \n\t" "rlc r7 \n\t"
        "rla r6 \n\t" "rlc r7 \n\t"
        "rla r6 \n\t" "rlc r7 \n\t"
        "add r6, r8 \n\t" "addc r7, r9 \n\t"
        "sub r5, r8 \n\t" "sbc r9 \n\t"
        /* (r7:r6) = 0xDB41 * w = (w << 16) - 9407 * w. */
        "mov #0, r6 \n\t"
        "sub r8, r6 \n\t"
        "mov r5, r7 \n\t"
        "subc r9, r7 \n\t"
        /* r[i] = lo + c_lo; next carry = (hi + c_hi + c0) + w. */
        "add r6, r11 \n\t"
        "mov r11, 0(r12) \n\t"
        "mov #0, r15 \n\t"
        "addc r7, r14 \n\t"
        "adc r15 \n\t"
        "add r5, r14 \n\t"
        "adc r15 \n\t"
        uECC_MSP430_ADDA " #2, r12 \n\t"
        "mov r14, r11 \n\t"
        "mov r15, r14 \n\t"
        "dec r10 \n\t"
        "jnz 1b \n\t"
        /* Single-pass bit-255 fold: peel bit 15 of r[15] at -2(r12), u = (r14:r11) <= 0x03B681. */
        "mov -2(r12), r5 \n\t"
        "rla r5 \n\t"
        "rlc r11 \n\t"
        "rlc r14 \n\t"
        "clrc \n\t"
        "rrc r5 \n\t"
        "mov r5, -2(r12) \n\t"
        /* fold = 19 * (r14:r11) <= 0x468B93. */
        "mov r11, r6 \n\t"
        "mov r14, r7 \n\t"
        "rla r6 \n\t" "rlc r7 \n\t"
        "add r6, r11 \n\t" "addc r7, r14 \n\t"
        "rla r6 \n\t" "rlc r7 \n\t"
        "rla r6 \n\t" "rlc r7 \n\t"
        "rla r6 \n\t" "rlc r7 \n\t"
        "add r6, r11 \n\t" "addc r7, r14 \n\t"
        /* Add 32-bit fold into r[0..15] (cannot overflow bit 255). */
        uECC_MSP430_SUBA " #32, r12 \n\t"
        "add r11, 0(r12) \n\t"
        "addc r14, 2(r12) \n\t"
        ".set _o, 4 \n\t"
        ".rept 14 \n\t"
        "addc #0, _o(r12) \n\t"
        ".set _o, _o + 2 \n\t"
        ".endr \n\t"
#if uECC_MSP430_CPUX
        FE25519_MSP430_POPM " #6, r10 \n\t"
#else
        "pop r10 \n\t" "pop r9 \n\t" "pop r8 \n\t"
        "pop r7 \n\t" "pop r6 \n\t" "pop r5 \n\t"
#endif
        : "+r" (r12), "+r" (r13)
        :
        : "r11", "r14", "r15", "cc", "memory"
    );
}
#define asm_fe25519_mul121665 1
#endif /* fe25519_mul121665 HWMULT */

#if !uECC_X25519_COMB
/* fe25519_mul9(r, a): r = (9 * a) mod (2^256 - 38), constant time, aliasing-safe. */
#if (uECC_MSP430_HWMULT == 32)
/* MPY32: single-pass pre-fold + 7 x 32-bit 16x32 MPY=9 with @r14+ = &RES0 streaming. */
uECC_NOINLINE static void fe25519_mul9(uint16_t *r, const uint16_t *a) {
    register uint16_t *r12 __asm__("r12") = r;
    register const uint16_t *r13 __asm__("r13") = a;
    __asm__ volatile (
        uECC_MSP430_DINT
        "mov #9, " uECC_MSP430_MPY " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r14 \n\t"
        /* Pre-fold top 32-bit limb (28(r13), 30(r13)): 16x32 rdy=[t0+3, t1+3, t1+4]. */
        "mov 28(r13), " uECC_MSP430_OP2L " \n\t"
        "mov 30(r13), " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, 28(r12) \n\t"       /* RES0 at t1+2 >= t0+3 (t1-2); ends t1+4 */
        "mov @r14+, r15 \n\t"           /* RES1 at t1+6 >= t1+3; ends t1+6 */
        "mov @r14, r11 \n\t"            /* RES2 at t1+8 >= t1+4; r14 stays at RES2 */
        "sub #4, r14 \n\t"              /* r14 back to RES0 (1 cyc CG #4) */
        /* Peel bit 31 of r15 (rem_hi <= 0x7FFF) -> q = 2*carry + b31 <= 17. */
        "rla r15 \n\t"
        "rlc r11 \n\t"
        "clrc \n\t"
        "rrc r15 \n\t"
        "mov r15, 30(r12) \n\t"
        /* fold = 19 * q <= 323 in r11. */
        "mov r11, r15 \n\t"
        "rla r15 \n\t"
        "add r15, r11 \n\t"
        "rla r15 \n\t"
        "rla r15 \n\t"
        "rla r15 \n\t"
        "add r15, r11 \n\t"
        /* 7 x 32-bit limbs (words 0..13): 21 cycles per 32-bit limb, 0 nops. */
        ".set _o, 0 \n\t"
        ".rept 7 \n\t"
        "mov @r13+, " uECC_MSP430_OP2L " \n\t"
        "mov @r13+, " uECC_MSP430_OP2H " \n\t"
        "add @r14+, r11 \n\t"           /* reads RES0 at t1+2 >= t0+3 (t1-1) */
        "mov r11, _o(r12) \n\t"         /* ends t1+5 */
        "mov @r14+, r15 \n\t"           /* reads RES1 at t1+7 >= t1+3; ends t1+7 */
        "adc r15 \n\t"
        "mov @r14, r11 \n\t"            /* reads RES2 at t1+10 >= t1+4; r14 stays at RES2 */
        "adc r11 \n\t"
        "mov r15, _o+2(r12) \n\t"
        "sub #4, r14 \n\t"              /* r14 back to RES0 (1 cyc CG #4) */
        ".set _o, _o + 4 \n\t"
        ".endr \n\t"
        /* Final carry (<= 9) into rem at 28..30(r12). */
        "add r11, 28(r12) \n\t"
        "addc #0, 30(r12) \n\t"
        uECC_MSP430_RINT
        : "+r" (r12), "+r" (r13)
        :
        : "r11", "r14", "r15", "cc", "memory"
    );
}
#define asm_fe25519_mul9 1

#elif (uECC_MSP430_HWMULT == 16)
/* MPY16: single-pass pre-fold of a[15]*9, then 15 x 16-bit MPY=9 words. */
uECC_NOINLINE static void fe25519_mul9(uint16_t *r, const uint16_t *a) {
    register uint16_t *r12 __asm__("r12") = r;
    register const uint16_t *r13 __asm__("r13") = a;
    __asm__ volatile (
        uECC_MSP430_DINT
        "mov #9, " uECC_MSP430_MPY " \n\t"
        "mov 30(r13), " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_MPY16_GAP "\n\t"
        "mov " uECC_MSP430_RESLO ", r14 \n\t"
        "mov " uECC_MSP430_RESHI ", r11 \n\t"
        "rla r14 \n\t"
        "rlc r11 \n\t"
        "clrc \n\t"
        "rrc r14 \n\t"
        "mov r14, 30(r12) \n\t"
        /* fold = 19 * q <= 323 in r11. */
        "mov r11, r15 \n\t"
        "rla r15 \n\t"
        "add r15, r11 \n\t"
        "rla r15 \n\t"
        "rla r15 \n\t"
        "rla r15 \n\t"
        "add r15, r11 \n\t"
        ".set _o, 0 \n\t"
        ".rept 15 \n\t"
        "mov @r13+, " uECC_MSP430_OP2 " \n\t"
        uECC_MSP430_MPY16_GAP "\n\t"
        "add " uECC_MSP430_RESLO ", r11 \n\t"
        "mov r11, _o(r12) \n\t"
        "mov " uECC_MSP430_RESHI ", r11 \n\t"
        "adc r11 \n\t"
        ".set _o, _o + 2 \n\t"
        ".endr \n\t"
        "add r11, 30(r12) \n\t"
        uECC_MSP430_RINT
        : "+r" (r12), "+r" (r13)
        :
        : "r11", "r14", "r15", "cc", "memory"
    );
}
#define asm_fe25519_mul9 1

#else /* uECC_MSP430_HWMULT == 0: single-pass shift-add 9*a = 8*a + a */
#define FE25519_MSP_MUL9_SW(CIN, COUT, OFF) \
    "mov @r13+, r15 \n\t"                   \
    "mov r15, r14 \n\t"                     \
    "mov #0, " COUT " \n\t"                 \
    "rla r14 \n\t" "rlc " COUT " \n\t"      \
    "rla r14 \n\t" "rlc " COUT " \n\t"      \
    "rla r14 \n\t" "rlc " COUT " \n\t"      \
    "add " CIN ", r14 \n\t"                 \
    "adc " COUT " \n\t"                     \
    "add r15, r14 \n\t"                     \
    "adc " COUT " \n\t"                     \
    "mov r14, " #OFF "(r12) \n\t"

uECC_NOINLINE static void fe25519_mul9(uint16_t *r, const uint16_t *a) {
    register uint16_t *r12 __asm__("r12") = r;
    register const uint16_t *r13 __asm__("r13") = a;
    __asm__ volatile (
        uECC_MSP430_PUSH("r10")
        /* Pre-fold a[15] * 9 = (a[15] << 3) + a[15]. */
        "mov 30(r13), r15 \n\t"
        "mov r15, r14 \n\t"
        "mov #0, r11 \n\t"
        "rla r14 \n\t" "rlc r11 \n\t"
        "rla r14 \n\t" "rlc r11 \n\t"
        "rla r14 \n\t" "rlc r11 \n\t"
        "add r15, r14 \n\t"
        "adc r11 \n\t"
        "rla r14 \n\t" "rlc r11 \n\t"
        "clrc \n\t" "rrc r14 \n\t"
        "mov r14, 30(r12) \n\t"
        "mov r11, r15 \n\t"
        "rla r15 \n\t" "add r15, r11 \n\t"
        "rla r15 \n\t" "rla r15 \n\t" "rla r15 \n\t"
        "add r15, r11 \n\t"
        FE25519_MSP_MUL9_SW("r11", "r10", 0)
        FE25519_MSP_MUL9_SW("r10", "r11", 2)
        FE25519_MSP_MUL9_SW("r11", "r10", 4)
        FE25519_MSP_MUL9_SW("r10", "r11", 6)
        FE25519_MSP_MUL9_SW("r11", "r10", 8)
        FE25519_MSP_MUL9_SW("r10", "r11", 10)
        FE25519_MSP_MUL9_SW("r11", "r10", 12)
        FE25519_MSP_MUL9_SW("r10", "r11", 14)
        FE25519_MSP_MUL9_SW("r11", "r10", 16)
        FE25519_MSP_MUL9_SW("r10", "r11", 18)
        FE25519_MSP_MUL9_SW("r11", "r10", 20)
        FE25519_MSP_MUL9_SW("r10", "r11", 22)
        FE25519_MSP_MUL9_SW("r11", "r10", 24)
        FE25519_MSP_MUL9_SW("r10", "r11", 26)
        FE25519_MSP_MUL9_SW("r11", "r10", 28)
        "add r10, 30(r12) \n\t"
        uECC_MSP430_POP("r10")
        : "+r" (r12), "+r" (r13)
        :
        : "r11", "r14", "r15", "cc", "memory"
    );
}
#undef FE25519_MSP_MUL9_SW
#define asm_fe25519_mul9 1
#endif /* fe25519_mul9 HWMULT */
#endif /* !uECC_X25519_COMB */
#endif /* uECC_SUPPORTS_x25519 */

#endif /* uECC_X25519_ASM_HELPERS */

#if uECC_X25519_ASM_ADDSUB

/* fe25519_addsub(sum, diff, a, b): single-pass pre-fold computing sum = a+b and
   diff = a-b mod (2^256 - 38) loading every word of a and b exactly once.
   Packs all 4 carry/!borrow streams into r11 using 1-cycle (bit #8, r11 / rlc r11).
   Contract: sum != diff and neither aliases a or b. Saves/restores r4..r10 manually. */
#define FE25519_MSP_ADDSUB_CHUNK3(OFF) \
    "mov @r14+, r4 \n\t"               \
    "mov @r14+, r5 \n\t"               \
    "mov @r14+, r6 \n\t"               \
    "mov r4, r7 \n\t"                  \
    "mov r5, r8 \n\t"                  \
    "mov r6, r9 \n\t"                  \
    "bit #8, r11 \n\t"                 \
    "adc r4 \n\t"                      \
    "adc r5 \n\t"                      \
    "adc r6 \n\t"                      \
    "rlc r11 \n\t"                     \
    "bit #8, r11 \n\t"                 \
    "mov @r15+, r10 \n\t"              \
    "addc r10, r4 \n\t"                \
    "mov r4, " #OFF "(r12) \n\t"       \
    "mov @r15+, r4 \n\t"               \
    "addc r4, r5 \n\t"                 \
    "mov r5, " #OFF "+2(r12) \n\t"     \
    "mov @r15+, r5 \n\t"               \
    "addc r5, r6 \n\t"                 \
    "rlc r11 \n\t"                     \
    "mov r6, " #OFF "+4(r12) \n\t"     \
    "bit #8, r11 \n\t"                 \
    "sbc r7 \n\t"                      \
    "sbc r8 \n\t"                      \
    "sbc r9 \n\t"                      \
    "rlc r11 \n\t"                     \
    "bit #8, r11 \n\t"                 \
    "subc r10, r7 \n\t"                \
    "subc r4, r8 \n\t"                 \
    "subc r5, r9 \n\t"                 \
    "rlc r11 \n\t"                     \
    "mov r7, " #OFF "(r13) \n\t"       \
    "mov r8, " #OFF "+2(r13) \n\t"     \
    "mov r9, " #OFF "+4(r13) \n\t"

uECC_NOINLINE static void fe25519_addsub(uint16_t *sum,
                                         uint16_t *diff,
                                         const uint16_t *a,
                                         const uint16_t *b) {
    register uint16_t *r12 __asm__("r12") = sum;
    register uint16_t *r13 __asm__("r13") = diff;
    register const uint16_t *r14 __asm__("r14") = a;
    register const uint16_t *r15 __asm__("r15") = b;
    __asm__ volatile (
#if uECC_MSP430_CPUX
        FE25519_MSP430_PUSHM " #7, r10 \n\t"
#else
        "push r4 \n\t" "push r5 \n\t" "push r6 \n\t" "push r7 \n\t"
        "push r8 \n\t" "push r9 \n\t" "push r10 \n\t"
#endif
        /* Pre-fold top word a[15] +/- b[15]:
           rem_sum -> 30(r12), fold_sum -> r10; rem_diff -> 30(r13), fold_diff -> r11. */
        "mov 30(r14), r4 \n\t"
        "mov 30(r15), r5 \n\t"
        "mov r4, r6 \n\t"
        "add r5, r6 \n\t"
        "mov #0, r10 \n\t"
        "rlc r10 \n\t"
        "rla r6 \n\t"
        "rlc r10 \n\t"
        "clrc \n\t"
        "rrc r6 \n\t"
        "mov r6, 30(r12) \n\t"
        "mov r10, r7 \n\t"
        "rla r7 \n\t" "add r7, r10 \n\t"
        "rla r7 \n\t" "rla r7 \n\t" "rla r7 \n\t"
        "add r7, r10 \n\t"              /* fold_sum in r10 */
        "sub r5, r4 \n\t"
        "mov #0, r11 \n\t"
        "rlc r11 \n\t"
        "rla r4 \n\t"
        "rlc r11 \n\t"
        "setc \n\t"
        "rrc r4 \n\t"
        "mov r4, 30(r13) \n\t"
        "xor #3, r11 \n\t"
        "mov r11, r7 \n\t"
        "rla r7 \n\t" "add r7, r11 \n\t"
        "rla r7 \n\t" "rla r7 \n\t" "rla r7 \n\t"
        "add r7, r11 \n\t"              /* fold_diff in r11 */
        /* Chunk 0 (words 0..2): builds initial 4-bit carry ring in r11 = (S1, S2, D1, D2). */
        "mov @r14+, r4 \n\t"
        "mov @r14+, r5 \n\t"
        "mov @r14+, r6 \n\t"
        "mov r4, r7 \n\t"
        "mov r5, r8 \n\t"
        "mov r6, r9 \n\t"
        /* D1 first into r7..r9 using r11 = fold_diff, freeing r11 for the carry ring! */
        "sub r11, r7 \n\t"
        "sbc r8 \n\t"
        "sbc r9 \n\t"
        "mov #0, r11 \n\t"
        "rlc r11 \n\t"                  /* bit 0 = D1 (will shift later) -> actually build in order! */
        /* Re-order cleanly: save fold_diff on r11? Better: do S1, S2, D1, D2 in order using r10=fold_sum!
           Save D1 in bit 0 of r11? No, just do S1 -> r10_out, wait: r10 is needed for b[0]!
           Hold fold_diff in r10? No, S1 consumes r10 first, then D1 consumes fold_diff before ring completes! */
        /* Restart chunk 0 cleanly: r11 = fold_diff, r10 = fold_sum, use stack? No!
           Just do S1 (consumes r10 -> r10 = S1), S2 (loads b0 into r4 after storing? Wait: r10 holds S1!).
           Use r11 for carry ring: save fold_diff into r7..r9 FIRST (already done above!),
           so r11 now holds D1 in bit 0, and we put S1, S2, D2 in order:
           Actually we want ring order (bit3=S1, bit2=S2, bit1=D1, bit0=D2) on exit!
           Let's shift them into r11 in exact order S1, S2, D1, D2:
           Wait: D1 was already computed into C -> save D1 in bit 0 of r11? No, we need S1, S2 BEFORE D1! */
        /* Store D1 temporarily in r11 (0 or 1); compute S1 into C, S2 into C, then pack (S1,S2,D1,D2)! */
        "rla r11 \n\t"                  /* r11 = D1 << 1 */
        "add r10, r4 \n\t"
        "adc r5 \n\t"
        "adc r6 \n\t"
        "mov #0, r10 \n\t"
        "rlc r10 \n\t"                  /* r10 = S1 (0 or 1) */
        "rla r10 \n\t"
        "rla r10 \n\t"
        "rla r10 \n\t"                  /* r10 = S1 << 3 */
        "bis r10, r11 \n\t"             /* r11 = (S1 << 3) | (D1 << 1) */
        "mov @r15+, r10 \n\t"           /* b[0] */
        "add r10, r4 \n\t"
        "mov r4, 0(r12) \n\t"
        "mov @r15+, r4 \n\t"            /* b[1] */
        "addc r4, r5 \n\t"
        "mov r5, 2(r12) \n\t"
        "mov @r15+, r5 \n\t"            /* b[2] */
        "addc r5, r6 \n\t"
        "mov r6, 4(r12) \n\t"           /* preserves C = S2! */
        "mov #0, r6 \n\t"
        "rlc r6 \n\t"
        "rla r6 \n\t"
        "rla r6 \n\t"                   /* r6 = S2 << 2 */
        "bis r6, r11 \n\t"              /* r11 = (S1 << 3) | (S2 << 2) | (D1 << 1) */
        "sub r10, r7 \n\t"
        "subc r4, r8 \n\t"
        "subc r5, r9 \n\t"              /* C = D2 */
        "adc r11 \n\t"                  /* r11 = (S1 << 3) | (S2 << 2) | (D1 << 1) | D2 !! */
        "mov r7, 0(r13) \n\t"
        "mov r8, 2(r13) \n\t"
        "mov r9, 4(r13) \n\t"
        /* Chunks 1..3 (words 3..11). */
        FE25519_MSP_ADDSUB_CHUNK3(6)
        FE25519_MSP_ADDSUB_CHUNK3(12)
        FE25519_MSP_ADDSUB_CHUNK3(18)
        /* Chunk 4 (words 12..14) + fold final carries into 30(r12) and 30(r13). */
        "mov @r14+, r4 \n\t"
        "mov @r14+, r5 \n\t"
        "mov @r14+, r6 \n\t"
        "mov r4, r7 \n\t"
        "mov r5, r8 \n\t"
        "mov r6, r9 \n\t"
        "bit #8, r11 \n\t"              /* C = S1 */
        "adc r4 \n\t"
        "adc r5 \n\t"
        "adc r6 \n\t"
        "addc #0, 30(r12) \n\t"         /* rem_sum += S1_out */
        "rla r11 \n\t"                  /* bit 3 = S2 */
        "bit #8, r11 \n\t"              /* C = S2 */
        "mov @r15+, r10 \n\t"
        "addc r10, r4 \n\t"
        "mov r4, 24(r12) \n\t"
        "mov @r15+, r4 \n\t"
        "addc r4, r5 \n\t"
        "mov r5, 26(r12) \n\t"
        "mov @r15+, r5 \n\t"
        "addc r5, r6 \n\t"
        "mov r6, 28(r12) \n\t"
        "addc #0, 30(r12) \n\t"         /* rem_sum += S2_out (<= 0x8001) */
        "rla r11 \n\t"                  /* bit 3 = D1 */
        "bit #8, r11 \n\t"              /* C = D1 */
        "sbc r7 \n\t"
        "sbc r8 \n\t"
        "sbc r9 \n\t"
        "subc #0, 30(r13) \n\t"         /* rem_diff -= bw_D1_out */
        "rla r11 \n\t"                  /* bit 3 = D2 */
        "bit #8, r11 \n\t"              /* C = D2 */
        "subc r10, r7 \n\t"
        "subc r4, r8 \n\t"
        "subc r5, r9 \n\t"
        "mov r7, 24(r13) \n\t"
        "mov r8, 26(r13) \n\t"
        "mov r9, 28(r13) \n\t"
        "subc #0, 30(r13) \n\t"         /* rem_diff -= bw_D2_out (in [0x7FFE, 0xFFFF]) */
#if uECC_MSP430_CPUX
        FE25519_MSP430_POPM " #7, r10 \n\t"
#else
        "pop r10 \n\t" "pop r9 \n\t" "pop r8 \n\t" "pop r7 \n\t"
        "pop r6 \n\t" "pop r5 \n\t" "pop r4 \n\t"
#endif
        : "+r" (r12), "+r" (r13), "+r" (r14), "+r" (r15)
        :
        : "r11", "cc", "memory"
    );
}
#undef FE25519_MSP_ADDSUB_CHUNK3
#define asm_fe25519_addsub 1

#endif /* uECC_X25519_ASM_ADDSUB */

#if uECC_X25519_FUSED_MUL && (uECC_MSP430_HWMULT == 32)

/* Fused column-wise MPY32 fe25519_mul(r, a, b): r = (a * b) mod (2^256 - 38).
   High-first (k=8..14 -> H[0..7] on stack, then k=0..7 popping H[k] via @r1+ into
   16x32 MAC(38, H[k]) and single-pass bit-255 fold popping L[0..6] directly into r).
   Aliasing-safe, constant time, supports small and -mlarge, zero --mpy-check violations. */
uECC_NOINLINE static void fe25519_mul(uint16_t *r, const uint16_t *a, const uint16_t *b) {
    register uint16_t *r12 __asm__("r12") = r;
    register const uint16_t *r13 __asm__("r13") = a;
    register const uint16_t *r14 __asm__("r14") = b;
    __asm__ volatile (
        "" FE25519_MSP430_PUSHM " #7, r10 \n\t"
        uECC_MSP430_DINT
        uECC_MSP430_PUSH("r12")
        "" uECC_MSP430_SUBA " #60, r1 \n\t"
        "mov " uECC_MSP430_SUMEXT_IMM ", r12 \n\t"
        "clr r15 \n\t"
        "mov 28(r13), r8 \n\t"
        "mov 30(r13), r9 \n\t"
        "" uECC_MSP430_ADDA " #4, r14 \n\t"
        "mov r8, " uECC_MSP430_MPY32L " \n\t"
        "mov r9, " uECC_MSP430_MPY32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov 24(r13), r6 \n\t"
        "mov 26(r13), r7 \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov 20(r13), r4 \n\t"
        "mov 22(r13), r5 \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 16(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 18(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 12(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 14(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 8(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 10(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 4(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 6(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 0(r1) \n\t"
        "mov @r10+, 2(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "" uECC_MSP430_SUBA " #24, r14 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov 16(r13), r10 \n\t"
        "mov 18(r13), r11 \n\t"
        "mov r10, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r11, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 12(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 14(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 8(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 10(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 4(r1) \n\t"
        "mov @r10+, 6(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "" uECC_MSP430_SUBA " #20, r14 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov 16(r13), r10 \n\t"
        "mov 18(r13), r11 \n\t"
        "mov r10, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r11, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 12(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 14(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 8(r1) \n\t"
        "mov @r10+, 10(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "" uECC_MSP430_SUBA " #16, r14 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov 16(r13), r10 \n\t"
        "mov 18(r13), r11 \n\t"
        "mov r10, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r11, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 12(r1) \n\t"
        "mov @r10+, 14(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "" uECC_MSP430_SUBA " #12, r14 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 16(r1) \n\t"
        "mov @r10+, 18(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "" uECC_MSP430_SUBA " #8, r14 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 20(r1) \n\t"
        "mov @r10+, 22(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "" uECC_MSP430_SUBA " #4, r14 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 24(r1) \n\t"
        "mov @r10+, 26(r1) \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10, 30(r1) \n\t"
        "mov #38, " uECC_MSP430_MPY " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "mov @r13+, r4 \n\t"
        "mov @r13+, r5 \n\t"
        "mov @r13+, r6 \n\t"
        "mov @r13+, r7 \n\t"
        "mov @r13+, r8 \n\t"
        "mov @r13+, r9 \n\t"
        "" uECC_MSP430_SUBA " #32, r14 \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov @r12, " uECC_MSP430_RES2 " \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #4, r14 \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #8, r14 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #12, r14 \n\t"
        "mov @r13, " uECC_MSP430_MAC32L " \n\t"
        "mov 2(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #16, r14 \n\t"
        "mov 4(r13), " uECC_MSP430_MAC32L " \n\t"
        "mov 6(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r13, r10 \n\t"
        "mov 2(r13), r11 \n\t"
        "mov r10, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r11, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #20, r14 \n\t"
        "mov 8(r13), " uECC_MSP430_MAC32L " \n\t"
        "mov 10(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 4(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 6(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r13, r10 \n\t"
        "mov 2(r13), r11 \n\t"
        "mov r10, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r11, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #24, r14 \n\t"
        "mov 12(r13), " uECC_MSP430_MAC32L " \n\t"
        "mov 14(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 8(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 10(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 4(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 6(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r13, r10 \n\t"
        "mov 2(r13), r11 \n\t"
        "mov r10, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r11, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #28, r14 \n\t"
        "mov 16(r13), " uECC_MSP430_MAC32L " \n\t"
        "mov 18(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 12(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 14(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 8(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 10(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 4(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 6(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r13, r10 \n\t"
        "mov 2(r13), r11 \n\t"
        "mov r10, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r11, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, r8 \n\t"
        "mov @r10+, r9 \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, r6 \n\t"
        "mov @r10, r7 \n\t"
        "rla r9 \n\t"
        "rlc r6 \n\t"
        "rlc r7 \n\t"
        "rlc r15 \n\t"
        "clrc \n\t"
        "rrc r9 \n\t"
        "mov #19, " uECC_MSP430_MPY " \n\t"
        "mov r6, " uECC_MSP430_OP2L " \n\t"
        "mov r7, " uECC_MSP430_OP2H " \n\t"
        "mov r15, r11 \n\t"
        "rla r11 \n\t"
        "add r11, r15 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "add r11, r15 \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, r6 \n\t"
        "mov @r10+, r7 \n\t"
        "add @r10, r15 \n\t"
        "" uECC_MSP430_MOVA " 28(r1), r12 \n\t"
        "add @r1+, r6 \n\t"
        "mov r6, 0(r12) \n\t"
        "addc @r1+, r7 \n\t"
        "mov r7, 2(r12) \n\t"
        "addc @r1+, r15 \n\t"
        "mov r15, 4(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 6(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 8(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 10(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 12(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 14(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 16(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 18(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 20(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 22(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 24(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 26(r12) \n\t"
        "adc r8 \n\t"
        "mov r8, 28(r12) \n\t"
        "adc r9 \n\t"
        "mov r9, 30(r12) \n\t"
        "" uECC_MSP430_ADDA " #" uECC_MSP430_PS ", r1 \n\t"
        uECC_MSP430_RINT
        "" FE25519_MSP430_POPM " #7, r10 \n\t"
        : "+r" (r12), "+r" (r13), "+r" (r14)
        :
        : "r11", "r15", "cc", "memory"
    );
}
#define asm_fe25519_mul 1

#if uECC_SQUARE_FUNC
/* Fused column-wise MPY32 fe25519_sq(r, a): r = a^2 mod (2^256 - 38).
   Drops D[8] = bit255(a) from 32x32 MAC32s (36 MACs instead of 43), folding D[8]*a[4..6]
   in Phase 1 cols 12..14 (cached) and 38*D[8]*a[0..3] in Phase 2 cols 0..3 while popping
   H[0..7] via @r1+. Aliasing-safe, constant time, small/-mlarge, zero --mpy-check violations. */
uECC_NOINLINE static void fe25519_sq(uint16_t *r, const uint16_t *a) {
    register uint16_t *r12 __asm__("r12") = r;
    register const uint16_t *r13 __asm__("r13") = a;
    __asm__ volatile (
        "" FE25519_MSP430_PUSHM " #7, r10 \n\t"
        uECC_MSP430_DINT
        uECC_MSP430_PUSH("r12")
        "" uECC_MSP430_SUBA " #90, r1 \n\t"
        "" uECC_MSP430_MOVA " r13, r14 \n\t"
        "" uECC_MSP430_ADDA " #4, r14 \n\t"
        "mov @r14+, r11 \n\t"
        "rla r11 \n\t"
        "mov r11, 60(r1) \n\t"
        "mov @r14+, r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 62(r1) \n\t"
        "mov @r14+, r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 64(r1) \n\t"
        "mov @r14+, r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 66(r1) \n\t"
        "mov @r14+, r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 68(r1) \n\t"
        "mov @r14+, r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 70(r1) \n\t"
        "mov @r14+, r4 \n\t"
        "mov r4, r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 72(r1) \n\t"
        "mov @r14+, r5 \n\t"
        "mov r5, r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 74(r1) \n\t"
        "mov @r14+, r6 \n\t"
        "mov r6, r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 76(r1) \n\t"
        "mov @r14+, r7 \n\t"
        "mov r7, r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 78(r1) \n\t"
        "mov @r14+, r8 \n\t"
        "mov r8, r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 80(r1) \n\t"
        "mov @r14+, r9 \n\t"
        "mov r9, r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 82(r1) \n\t"
        "mov @r14+, r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 84(r1) \n\t"
        "mov @r14+, r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 86(r1) \n\t"
        "clr r11 \n\t"
        "rlc r11 \n\t"
        "mov r11, 88(r1) \n\t"
        "mov r4, " uECC_MSP430_MPY32L " \n\t"
        "mov r5, " uECC_MSP430_MPY32H " \n\t"
        "mov r4, " uECC_MSP430_OP2L " \n\t"
        "mov r5, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_SUMEXT_IMM ", r12 \n\t"
        "clr r15 \n\t"
        "" uECC_MSP430_MOVA " r1, r14 \n\t"
        "" uECC_MSP430_ADDA " #76, r14 \n\t"
        "mov 12(r13), " uECC_MSP430_MAC32L " \n\t"
        "mov 14(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 8(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 10(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 4(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 6(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 0(r1) \n\t"
        "mov @r10+, 2(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "" uECC_MSP430_SUBA " #12, r14 \n\t"
        "mov @r14+, r10 \n\t"
        "bic #1, r10 \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 12(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 14(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov 8(r13), " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov 10(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 4(r1) \n\t"
        "mov @r10+, 6(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "" uECC_MSP430_SUBA " #8, r14 \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r6, " uECC_MSP430_OP2L " \n\t"
        "mov r7, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov 12(r13), r10 \n\t"
        "mov 14(r13), r11 \n\t"
        "mov r10, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r11, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 8(r1) \n\t"
        "mov @r10+, 10(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "" uECC_MSP430_SUBA " #8, r14 \n\t"
        "mov @r14+, r10 \n\t"
        "bic #1, r10 \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 12(r1) \n\t"
        "mov @r10+, 14(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov 88(r1), " uECC_MSP430_MAC " \n\t"
        "mov r4, " uECC_MSP430_OP2L " \n\t"
        "mov r5, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #4, r14 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov r8, " uECC_MSP430_OP2L " \n\t"
        "mov r9, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 16(r1) \n\t"
        "mov @r10+, 18(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov 88(r1), " uECC_MSP430_MAC " \n\t"
        "mov r6, " uECC_MSP430_OP2L " \n\t"
        "mov r7, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #4, r14 \n\t"
        "mov @r14+, r10 \n\t"
        "bic #1, r10 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 20(r1) \n\t"
        "mov @r10+, 22(r1) \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov #0, " uECC_MSP430_RES2 " \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov 88(r1), " uECC_MSP430_MAC " \n\t"
        "mov r8, " uECC_MSP430_OP2L " \n\t"
        "mov r9, " uECC_MSP430_OP2H " \n\t"
        "mov 28(r13), r10 \n\t"
        "mov 30(r13), r11 \n\t"
        "mov r10, " uECC_MSP430_MAC32L " \n\t"
        "mov r11, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 24(r1) \n\t"
        "mov @r10+, 26(r1) \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10, 30(r1) \n\t"
        "mov #38, " uECC_MSP430_MPY " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "mov @r13+, r4 \n\t"
        "mov @r13+, r5 \n\t"
        "mov @r13+, r6 \n\t"
        "mov @r13+, r7 \n\t"
        "mov @r13+, r8 \n\t"
        "mov @r13+, r9 \n\t"
        "mov #0, r10 \n\t"
        "sub 84(r1), r10 \n\t"
        "and #38, r10 \n\t"
        "mov r10, 84(r1) \n\t"
        "mov r10, " uECC_MSP430_MAC " \n\t"
        "mov r4, " uECC_MSP430_OP2L " \n\t"
        "mov r5, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #28, r14 \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r4, " uECC_MSP430_OP2L " \n\t"
        "mov r5, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov @r12, " uECC_MSP430_RES2 " \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "mov 80(r1), " uECC_MSP430_MAC " \n\t"
        "mov r6, " uECC_MSP430_OP2L " \n\t"
        "mov r7, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov @r12, " uECC_MSP430_RES2 " \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "mov 76(r1), " uECC_MSP430_MAC " \n\t"
        "mov r8, " uECC_MSP430_OP2L " \n\t"
        "mov r9, " uECC_MSP430_OP2H " \n\t"
        "nop \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r6, " uECC_MSP430_OP2L " \n\t"
        "mov r7, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "mov 72(r1), " uECC_MSP430_MAC " \n\t"
        "mov @r13, " uECC_MSP430_OP2L " \n\t"
        "mov 2(r13), " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #4, r14 \n\t"
        "mov @r14+, r10 \n\t"
        "bic #1, r10 \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #4, r14 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov r8, " uECC_MSP430_OP2L " \n\t"
        "mov r9, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #8, r14 \n\t"
        "mov @r14+, r10 \n\t"
        "bic #1, r10 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #8, r14 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov @r14+, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r13, r10 \n\t"
        "mov 2(r13), r11 \n\t"
        "mov r10, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r11, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, 28(r1) \n\t"
        "mov @r10+, 30(r1) \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, " uECC_MSP430_RES0 " \n\t"
        "mov @r10, " uECC_MSP430_RES1 " \n\t"
        "mov r15, " uECC_MSP430_RES2 " \n\t"
        "clr r15 \n\t"
        "mov #0, " uECC_MSP430_RES3 " \n\t"
        "mov #38, " uECC_MSP430_MAC " \n\t"
        "mov @r1+, " uECC_MSP430_OP2L " \n\t"
        "mov @r1+, " uECC_MSP430_OP2H " \n\t"
        "" uECC_MSP430_SUBA " #12, r14 \n\t"
        "mov @r14+, r10 \n\t"
        "bic #1, r10 \n\t"
        "mov @r13, " uECC_MSP430_MAC32L " \n\t"
        "mov 2(r13), " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov @r14+, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "mov r8, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r9, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r6, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r7, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov @r14+, r10 \n\t"
        "mov @r14+, r11 \n\t"
        "nop \n\t"
        "mov r4, " uECC_MSP430_MAC32L " \n\t"
        "add @r12, r15 \n\t"
        "mov r5, " uECC_MSP430_MAC32H " \n\t"
        "mov r10, " uECC_MSP430_OP2L " \n\t"
        "mov r11, " uECC_MSP430_OP2H " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, r8 \n\t"
        "mov @r10+, r9 \n\t"
        "add @r12, r15 \n\t"
        "mov @r10+, r6 \n\t"
        "mov @r10, r7 \n\t"
        "rla r9 \n\t"
        "rlc r6 \n\t"
        "rlc r7 \n\t"
        "rlc r15 \n\t"
        "clrc \n\t"
        "rrc r9 \n\t"
        "mov #19, " uECC_MSP430_MPY " \n\t"
        "mov r6, " uECC_MSP430_OP2L " \n\t"
        "mov r7, " uECC_MSP430_OP2H " \n\t"
        "mov r15, r11 \n\t"
        "rla r11 \n\t"
        "add r11, r15 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "rla r11 \n\t"
        "add r11, r15 \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r10 \n\t"
        "mov @r10+, r6 \n\t"
        "mov @r10+, r7 \n\t"
        "add @r10, r15 \n\t"
        "" uECC_MSP430_MOVA " 58(r1), r12 \n\t"
        "add @r1+, r6 \n\t"
        "mov r6, 0(r12) \n\t"
        "addc @r1+, r7 \n\t"
        "mov r7, 2(r12) \n\t"
        "addc @r1+, r15 \n\t"
        "mov r15, 4(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 6(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 8(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 10(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 12(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 14(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 16(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 18(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 20(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 22(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 24(r12) \n\t"
        "mov @r1+, r10 \n\t"
        "adc r10 \n\t"
        "mov r10, 26(r12) \n\t"
        "adc r8 \n\t"
        "mov r8, 28(r12) \n\t"
        "adc r9 \n\t"
        "mov r9, 30(r12) \n\t"
        "" uECC_MSP430_ADDA " #(30+" uECC_MSP430_PS "), r1 \n\t"
        uECC_MSP430_RINT
        "" FE25519_MSP430_POPM " #7, r10 \n\t"
        : "+r" (r12), "+r" (r13)
        :
        : "r11", "r14", "r15", "cc", "memory"
    );
}
#define asm_fe25519_sq 1
#endif /* uECC_SQUARE_FUNC */

#endif /* uECC_X25519_FUSED_MUL && (uECC_MSP430_HWMULT == 32) */

/* ---- MSP430 MPY32 fe25519_reduce512 (used when fused mul/sq are not both enabled) ---- */
#if uECC_X25519_ASM_HELPERS && (uECC_MSP430_HWMULT == 32) && \
    !(asm_fe25519_mul && (asm_fe25519_sq || !uECC_SQUARE_FUNC))

#define FE25519_MSP_RED32_STEP(CIN, COUT, OFF) \
    "mov @r9+, " uECC_MSP430_OP2L " \n\t"      \
    "mov @r9+, " uECC_MSP430_OP2H " \n\t"      \
    "add @r15+, " CIN " \n\t"                  \
    "mov @r15+, r14 \n\t"                      \
    "adc r14 \n\t"                             \
    "mov @r15, " COUT " \n\t"                  \
    "adc " COUT " \n\t"                        \
    "add @r13+, " CIN " \n\t"                  \
    "addc @r13+, r14 \n\t"                     \
    "adc " COUT " \n\t"                        \
    "mov " CIN ", " #OFF "(r12) \n\t"          \
    "mov r14, " #OFF "+2(r12) \n\t"            \
    "sub #4, r15 \n\t"

/* Single-pass 32-bit MPY32 fe25519_reduce512: pre-folds lo32[7] + 38*hi32[7] = rem + 2^31*q
   (rem <= 0x7FFFFFFF, q <= 77, fold = 19*q <= 1463), then streams 7 x 32-bit limbs with
   16x32 MPY=38 and @r15+ = &RES0 (0 nops, 0 --mpy-check violations, aliasing-safe). */
uECC_NOINLINE static void fe25519_reduce512(uint16_t *result, uint16_t *product) {
    register uint16_t *r12 __asm__("r12") = result;
    register uint16_t *r13 __asm__("r13") = product;
    __asm__ volatile (
        FE25519_MSP430_PUSHM " #2, r10 \n\t"
        uECC_MSP430_DINT
        uECC_MSP430_MOVA " r13, r9 \n\t"
        uECC_MSP430_ADDA " #32, r9 \n\t"        /* r9 = product + 32 (hi half) */
        "mov #38, " uECC_MSP430_MPY " \n\t"
        "mov " uECC_MSP430_RES0_IMM ", r15 \n\t"
        /* Pre-fold top 32-bit limb lo32[7] + 38*hi32[7]. */
        "mov 28(r9), " uECC_MSP430_OP2L " \n\t"
        "mov 30(r9), " uECC_MSP430_OP2H " \n\t"
        "mov 28(r13), r11 \n\t"
        "add @r15+, r11 \n\t"
        "mov r11, 28(r12) \n\t"
        "mov 30(r13), r14 \n\t"
        "addc @r15+, r14 \n\t"
        "mov @r15, r11 \n\t"
        "adc r11 \n\t"
        "sub #4, r15 \n\t"
        /* Peel bit 31 of r14 -> rem_hi <= 0x7FFF, q = 2*carry + b31 <= 77. */
        "rla r14 \n\t"
        "rlc r11 \n\t"
        "clrc \n\t"
        "rrc r14 \n\t"
        "mov r14, 30(r12) \n\t"
        /* fold = 19 * q <= 1463 in r11. */
        "mov r11, r14 \n\t"
        "rla r14 \n\t"
        "add r14, r11 \n\t"
        "rla r14 \n\t"
        "rla r14 \n\t"
        "rla r14 \n\t"
        "add r14, r11 \n\t"
        /* 7 x 32-bit limbs (words 0..13), alternating carry between r11 and r10. */
        FE25519_MSP_RED32_STEP("r11", "r10", 0)
        FE25519_MSP_RED32_STEP("r10", "r11", 4)
        FE25519_MSP_RED32_STEP("r11", "r10", 8)
        FE25519_MSP_RED32_STEP("r10", "r11", 12)
        FE25519_MSP_RED32_STEP("r11", "r10", 16)
        FE25519_MSP_RED32_STEP("r10", "r11", 20)
        FE25519_MSP_RED32_STEP("r11", "r10", 24)
        /* Final carry (r10 <= 39) into rem at 28..30(r12) (zero carry out). */
        "add r10, 28(r12) \n\t"
        "addc #0, 30(r12) \n\t"
        uECC_MSP430_RINT
        FE25519_MSP430_POPM " #2, r10 \n\t"
        : "+r" (r12), "+r" (r13)
        :
        : "r11", "r14", "r15", "cc", "memory"
    );
}
#undef FE25519_MSP_RED32_STEP
#define asm_fe25519_reduce512 1

#endif /* MSP430 MPY32 fe25519_reduce512 */

#undef FE25519_MSP430_PUSHM
#undef FE25519_MSP430_POPM
#undef uECC_MSP430_RES0_IMM
#undef uECC_MSP430_RESLO_IMM

#endif /* AVR / MSP430 X25519 ASM */

#endif /* _UECC_ASM_X25519_8_16_H_ */
