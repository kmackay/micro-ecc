/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */
/* Compact, constant-time FIPS 180-4 / RFC 6234 SHA-256 for uECC_HashContext.
   Uses a rolling 16-word message schedule (64 B stack) and stores K[64] and IV[8]
   in PROGMEM on AVR. Avoids uint64_t arithmetic for minimal 8/16-bit code size.
   uECC_SHA_COMPACT selects the internal compactness mode:
     0   = fast native (inline rotates and scalar a..h)
     1/2 = 8/16-bit compact (out-of-line byte-stepping rotates + v[8] loop)
     3   = 32-bit compact (inline rotates + v[8] loop; default for 32-bit L0-L2). */

#ifndef _UECC_SHA256_H_
#define _UECC_SHA256_H_

#if uECC_SUPPORTS_SHA256

#ifndef uECC_SHA_COMPACT
    #define uECC_SHA_COMPACT 0
#endif

#if defined(uECC_SHA512_HAS_HI32_ROM)
    #define uECC_SHA_SHARE_IV 1
    #define uECC_SHA_SHARE_K  (!asm_sha256_compress)
#else
    #define uECC_SHA_SHARE_IV 0
    #define uECC_SHA_SHARE_K  0
#endif

#if !uECC_SHA_SHARE_K
static const uint32_t sha256_K[64] uECC_COMB_PROGMEM = {
    0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL, 0x3956c25bUL, 0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL,
    0xd807aa98UL, 0x12835b01UL, 0x243185beUL, 0x550c7dc3UL, 0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL, 0xc19bf174UL,
    0xe49b69c1UL, 0xefbe4786UL, 0x0fc19dc6UL, 0x240ca1ccUL, 0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL,
    0x983e5152UL, 0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL, 0xc6e00bf3UL, 0xd5a79147UL, 0x06ca6351UL, 0x14292967UL,
    0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL, 0x53380d13UL, 0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL,
    0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL, 0xc76c51a3UL, 0xd192e819UL, 0xd6990624UL, 0xf40e3585UL, 0x106aa070UL,
    0x19a4c116UL, 0x1e376c08UL, 0x2748774cUL, 0x34b0bcb5UL, 0x391c0cb3UL, 0x4ed8aa4aUL, 0x5b9cca4fUL, 0x682e6ff3UL,
    0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL, 0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL
};
#endif /* !uECC_SHA_SHARE_K */

#if !uECC_SHA_SHARE_IV
static const uint32_t sha256_IV[8] uECC_COMB_PROGMEM = {
    0x6a09e667UL, 0xbb67ae85UL, 0x3c6ef372UL, 0xa54ff53aUL,
    0x510e527fUL, 0x9b05688cUL, 0x1f83d9abUL, 0x5be0cd19UL
};
#endif /* !uECC_SHA_SHARE_IV */

#if (uECC_PLATFORM == uECC_avr)
    #define sha256_read_u32_rom(p) ((uint32_t)pgm_read_dword(p))
#elif (uECC_PLATFORM == uECC_msp430) && uECC_HAVE_GNU_ASM
/* Work around an msp430-elf-gcc -Os codegen bug where folding a spilled
   post-increment pointer into a 32-bit addsi3 emits incd/add #-2 between
   add and addc, clobbering SR.C. Loading into a register pair first avoids it. */
#if !uECC_SHA_SHARE_K || !uECC_SHA_SHARE_IV
uECC_MAYBE_UNUSED
static uint32_t sha256_read_u32_msp430(const uint32_t *p) {
    uint32_t k = *p;
    __asm__("" : "+r" (k));
    return k;
}
#endif
    #define sha256_read_u32_rom(p) sha256_read_u32_msp430(p)
#else
    #define sha256_read_u32_rom(p) (*(p))
#endif

#if uECC_SHA_SHARE_K
    #define sha256_read_K(idx) sha512_read_hi32_rom(sha512_K, (idx))
#else
    #define sha256_read_K(idx) sha256_read_u32_rom(&sha256_K[(idx)])
#endif
#if uECC_SHA_SHARE_IV
    #define sha256_read_IV(idx) sha512_read_hi32_rom(sha512_IV, (idx))
#else
    #define sha256_read_IV(idx) sha256_read_u32_rom(&sha256_IV[(idx)])
#endif

#if !asm_sha256_compress || asm_sha256_need_c_fallback
#if (uECC_SHA_COMPACT == 1) || (uECC_SHA_COMPACT == 2)
/* Rotate-right (is_shr == 0) or logical shift-right (is_shr == 1) by public
   FIPS 180-4 constant n. Stepping by whole bytes first avoids up to 25 1-bit
   32-bit shifts on 8/16-bit targets without barrel shifters. */
uECC_NOINLINE static uint32_t sha256_rotshr(uint32_t x, uint8_t n, uint8_t is_shr) {
    if (is_shr) {
        return x >> n;
    }
    while (n >= 8u) {
        x = (x >> 8) | (x << 24);
        n = (uint8_t)(n - 8u);
    }
    while (n--) {
        x = (x >> 1) | (x << 31);
    }
    return x;
}

uECC_NOINLINE static uint32_t sha256_sigma3(uint32_t x,
                                            uint8_t r0,
                                            uint8_t r1,
                                            uint8_t r2,
                                            uint8_t is_shr) {
    return sha256_rotshr(x, r0, 0) ^ sha256_rotshr(x, r1, 0) ^ sha256_rotshr(x, r2, is_shr);
}
#elif uECC_RV_HAS_ZBB
static __inline__ __attribute__((always_inline)) uint32_t sha256_rotr(uint32_t x, unsigned n) {
    uint32_t r;
#if (uECC_PLATFORM == uECC_riscv64)
    __asm__("roriw %0, %1, %2" : "=r"(r) : "r"(x), "I"(n));
#else
    __asm__("rori %0, %1, %2" : "=r"(r) : "r"(x), "I"(n));
#endif
    return r;
}
#else
static uint32_t sha256_rotr(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}
#endif

#if uECC_RV_HAS_ZBB
static __inline__ __attribute__((always_inline)) uint32_t sha256_ch_zbb(uint32_t e,
                                                                        uint32_t f,
                                                                        uint32_t g) {
    uint32_t t;
    __asm__("andn %0, %2, %1" : "=r"(t) : "r"(e), "r"(g));
    return (e & f) ^ t;
}
#endif

static uint32_t sha256_load_be32(const uint8_t *p) {
#if uECC_RV_HAS_ZBB && (!defined(__BYTE_ORDER__) || (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__))
    /* block is always ctx->buf (offset 40 in 4B-aligned uECC_SHA256_State). */
    uint32_t v;
#if (uECC_PLATFORM == uECC_riscv64)
    __asm__("lwu %0, 0(%1)\n\trev8 %0, %0\n\tsrli %0, %0, 32"
            : "=&r"(v) : "r"(p), "m"(*(const uint8_t (*)[4])p));
#else
    __asm__("lw %0, 0(%1)\n\trev8 %0, %0"
            : "=&r"(v) : "r"(p), "m"(*(const uint8_t (*)[4])p));
#endif
    return v;
#else
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
#endif
}

#endif /* !asm_sha256_compress || asm_sha256_need_c_fallback */

uECC_NOINLINE static void sha256_store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

#if !asm_sha256_compress || asm_sha256_need_c_fallback
#if asm_sha256_need_c_fallback
uECC_CT_NOINLINE static void sha256_compress_c(uint32_t state[8], const uint8_t block[64]) {
#else
uECC_NOINLINE static void sha256_compress(uint32_t state[8], const uint8_t block[64]) {
#endif
    uint32_t W[16];
#if (uECC_SHA_COMPACT != 0)
    uint32_t v[8];
#else
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
#endif
    unsigned i;

    for (i = 0; i < 16u; ++i) {
        W[i] = sha256_load_be32(block + i * 4u);
    }
#if (uECC_SHA_COMPACT != 0)
    for (i = 0; i < 8u; ++i) {
        v[i] = state[i];
    }
#endif

    for (i = 0; i < 64u; ++i) {
        uint32_t w;
        uint32_t s0, s1, ch, maj, temp1, temp2;
        if (i < 16u) {
            w = W[i];
        } else {
            uint32_t w15 = W[(i + 1u) & 15u];
            uint32_t w2  = W[(i + 14u) & 15u];
#if (uECC_SHA_COMPACT == 1) || (uECC_SHA_COMPACT == 2)
            s0 = sha256_sigma3(w15, 7u, 18u, 3u, 1u);
            s1 = sha256_sigma3(w2, 17u, 19u, 10u, 1u);
#else
            s0 = sha256_rotr(w15, 7u) ^ sha256_rotr(w15, 18u) ^ (w15 >> 3);
            s1 = sha256_rotr(w2, 17u) ^ sha256_rotr(w2, 19u) ^ (w2 >> 10);
#endif
            w = W[i & 15u] + s0 + W[(i + 9u) & 15u] + s1;
            W[i & 15u] = w;
        }
#if (uECC_SHA_COMPACT != 0)
        {
#if uECC_SHA_OPT
            /* Circular state indexing eliminates per-round 7-word v[] shift;
               base returns to 0 after 64 rounds (64 % 8 == 0). */
            unsigned base = (0u - i) & 7u;
            unsigned ia = base;
            unsigned ib = (base + 1u) & 7u;
            unsigned ic = (base + 2u) & 7u;
            unsigned id = (base + 3u) & 7u;
            unsigned ie = (base + 4u) & 7u;
            unsigned if_ = (base + 5u) & 7u;
            unsigned ig = (base + 6u) & 7u;
            unsigned ih = (base + 7u) & 7u;
#if (uECC_SHA_COMPACT == 1) || (uECC_SHA_COMPACT == 2)
            s1 = sha256_sigma3(v[ie], 6u, 11u, 25u, 0u);
            s0 = sha256_sigma3(v[ia], 2u, 13u, 22u, 0u);
#else
            s1 = sha256_rotr(v[ie], 6u) ^ sha256_rotr(v[ie], 11u) ^ sha256_rotr(v[ie], 25u);
            s0 = sha256_rotr(v[ia], 2u) ^ sha256_rotr(v[ia], 13u) ^ sha256_rotr(v[ia], 22u);
#endif
#if uECC_RV_HAS_ZBB
            ch = sha256_ch_zbb(v[ie], v[if_], v[ig]);
#elif (uECC_PLATFORM == uECC_arm) || (uECC_PLATFORM == uECC_arm_thumb) || \
      (uECC_PLATFORM == uECC_arm_thumb2) || (uECC_PLATFORM == uECC_arm64) || \
      (uECC_PLATFORM == uECC_msp430)
            ch = (v[ie] & v[if_]) ^ ((~v[ie]) & v[ig]);
#else
            ch = v[ig] ^ (v[ie] & (v[if_] ^ v[ig]));
#endif
            temp1 = v[ih] + s1 + ch + sha256_read_K(i) + w;
            maj = (v[ia] & v[ib]) | (v[ic] & (v[ia] | v[ib]));
            temp2 = s0 + maj;

            v[id] += temp1;
            v[ih] = temp1 + temp2;
#else
            unsigned j;
#if (uECC_SHA_COMPACT == 1) || (uECC_SHA_COMPACT == 2)
            s1 = sha256_sigma3(v[4], 6u, 11u, 25u, 0u);
            s0 = sha256_sigma3(v[0], 2u, 13u, 22u, 0u);
#else
            s1 = sha256_rotr(v[4], 6u) ^ sha256_rotr(v[4], 11u) ^ sha256_rotr(v[4], 25u);
            s0 = sha256_rotr(v[0], 2u) ^ sha256_rotr(v[0], 13u) ^ sha256_rotr(v[0], 22u);
#endif
#if uECC_RV_HAS_ZBB
            ch = sha256_ch_zbb(v[4], v[5], v[6]);
#else
            ch = (v[4] & v[5]) ^ ((~v[4]) & v[6]);
#endif
            temp1 = v[7] + s1 + ch + sha256_read_K(i) + w;
            maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            temp2 = s0 + maj;

            for (j = 7u; j > 0u; --j) {
                v[j] = v[j - 1u];
            }
            v[4] += temp1;
            v[0] = temp1 + temp2;
#endif
        }
#else
        s1 = sha256_rotr(e, 6u) ^ sha256_rotr(e, 11u) ^ sha256_rotr(e, 25u);
#if uECC_RV_HAS_ZBB
        ch = sha256_ch_zbb(e, f, g);
#elif uECC_SHA_OPT && (uECC_PLATFORM != uECC_arm) && (uECC_PLATFORM != uECC_arm_thumb) && \
      (uECC_PLATFORM != uECC_arm_thumb2) && (uECC_PLATFORM != uECC_arm64) && \
      (uECC_PLATFORM != uECC_msp430)
        ch = g ^ (e & (f ^ g));
#else
        ch = (e & f) ^ ((~e) & g);
#endif
        temp1 = h + s1 + ch + sha256_read_K(i) + w;
        s0 = sha256_rotr(a, 2u) ^ sha256_rotr(a, 13u) ^ sha256_rotr(a, 22u);
#if uECC_SHA_OPT
        maj = (b & c) | (a & (b | c));
#else
        maj = (a & b) ^ (a & c) ^ (b & c);
#endif
        temp2 = s0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
#endif
    }

#if (uECC_SHA_COMPACT != 0)
    for (i = 0; i < 8u; ++i) {
        state[i] += v[i];
    }
#else
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
#endif
}
#endif /* !asm_sha256_compress || asm_sha256_need_c_fallback */

#if asm_sha256_compress
static void sha256_compress(uint32_t state[8], const uint8_t block[64]) {
#if uECC_ARM64_SHA_ASM
#if uECC_ARM64_STATIC_SHA2
    arm64_sha256_compress_hw(state, block, sha256_K);
#else
    if (uECC_ARM64_HAS_SHA2()) {
        arm64_sha256_compress_hw(state, block, sha256_K);
        return;
    }
    sha256_compress_c(state, block);
#endif
#elif defined(uECC_EMBEDDED_SHA256_COMPRESS)
    uECC_EMBEDDED_SHA256_COMPRESS(state, block, sha256_K);
#else
    x64_sha256_compress(state, block, sha256_K);
#endif
}
#endif /* asm_sha256_compress */

typedef uECC_SHA256_State uECC_sha256_builtin_ctx;

uECC_NOINLINE static void uECC_sha256_builtin_init(uECC_sha256_builtin_ctx *ctx) {
    unsigned i;
    for (i = 0; i < 8u; ++i) {
        ctx->state[i] = sha256_read_IV(i);
    }
    ctx->blocks_lo = 0;
    ctx->blocks_hi = 0;
    ctx->buflen = 0;
}

uECC_NOINLINE static void uECC_sha256_builtin_update(uECC_sha256_builtin_ctx *ctx,
                                                     const uint8_t *message,
                                                     size_t message_size) {
    while (message_size > 0) {
        ctx->buf[ctx->buflen++] = *message++;
        --message_size;
        if (ctx->buflen == 64u) {
            sha256_compress(ctx->state, ctx->buf);
            if (++ctx->blocks_lo == 0) {
                ++ctx->blocks_hi;
            }
            ctx->buflen = 0;
        }
    }
}

uECC_NOINLINE static void uECC_sha256_builtin_final(uECC_sha256_builtin_ctx *ctx,
                                                    uint8_t *hash_result) {
    uint8_t len_be[8];
    uint8_t pad = 0x80u;
    unsigned i;

    sha256_store_be32(len_be, (ctx->blocks_hi << 9) | (ctx->blocks_lo >> 23));
    sha256_store_be32(len_be + 4u, (ctx->blocks_lo << 9) | ((uint32_t)ctx->buflen << 3));

    uECC_sha256_builtin_update(ctx, &pad, 1u);
    pad = 0;
    while (ctx->buflen != 56u) {
        uECC_sha256_builtin_update(ctx, &pad, 1u);
    }
    uECC_sha256_builtin_update(ctx, len_be, 8u);

    for (i = 0; i < 8u; ++i) {
        sha256_store_be32(hash_result + i * 4u, ctx->state[i]);
    }
}

/* Access the typed state_buf member directly (uECC is the initial struct member),
   keeping the function-pointer thunks free of local variables (PIC18 XC8 v3.10). */
#define uECC_SHA256_CTX_PTR(hc) \
    (&((uECC_SHA256_HashContext *)(void *)(uintptr_t)(hc))->state_buf)

static void uECC_sha256_hc_init(const uECC_HashContext *base) {
    uECC_sha256_builtin_init(uECC_SHA256_CTX_PTR(base));
}

static void uECC_sha256_hc_update(const uECC_HashContext *base,
                                  const uint8_t *message,
                                  unsigned message_size) {
    uECC_sha256_builtin_update(uECC_SHA256_CTX_PTR(base), message, (size_t)message_size);
}

static void uECC_sha256_hc_finish(const uECC_HashContext *base, uint8_t *hash_result) {
    uECC_sha256_builtin_final(uECC_SHA256_CTX_PTR(base), hash_result);
}

uECC_NOINLINE void uECC_SHA256_HashContext_init(uECC_SHA256_HashContext *ctx) {
    ctx->uECC.init_hash = &uECC_sha256_hc_init;
    ctx->uECC.update_hash = &uECC_sha256_hc_update;
    ctx->uECC.finish_hash = &uECC_sha256_hc_finish;
    ctx->uECC.block_size = uECC_SHA256_BLOCK_SIZE;
    ctx->uECC.result_size = uECC_SHA256_RESULT_SIZE;
    ctx->uECC.tmp = ctx->tmp; /* Self-pointer: struct must not be copied/moved after init. */
    uECC_sha256_builtin_init(&ctx->state_buf);
}

#if uECC_HAS_ECDSA
uECC_NOINLINE static void uECC_sha256_hash_message(const uint8_t *message,
                                                   size_t message_size,
                                                   uint8_t digest[uECC_SHA256_RESULT_SIZE]) {
    uECC_sha256_builtin_ctx ctx;
    uECC_sha256_builtin_init(&ctx);
    uECC_sha256_builtin_update(&ctx, message, message_size);
    uECC_sha256_builtin_final(&ctx, digest);
}

#if uECC_SUPPORT_RECOVER_PUBKEY
uECC_NOINLINE
int uECC_sign_recoverable_sha256(const uint8_t *private_key,
                                 const uint8_t *message,
                                 size_t message_size,
                                 uint8_t *signature,
                                 uint8_t *recovery_id,
                                 uECC_Curve curve) {
#else
uECC_NOINLINE
int uECC_sign_sha256(const uint8_t *private_key,
                     const uint8_t *message,
                     size_t message_size,
                     uint8_t *signature,
                     uECC_Curve curve) {
#endif
#if (uECC_PLATFORM == uECC_pic18)
    uECC_SHA256_HashContext *ctx = &uECC_pic18_sha_ctx.s256;
#else
    uECC_SHA256_HashContext ctx_buf;
    uECC_SHA256_HashContext *ctx = &ctx_buf;
#endif
    uECC_SHA256_HashContext_init(ctx);
    return uECC_sign_with_hc(private_key, message, message_size, &ctx->uECC, sizeof(*ctx),
                             signature, uECC_RECID_ARG(recovery_id) curve);
}

#if uECC_SUPPORT_RECOVER_PUBKEY
int uECC_sign_sha256(const uint8_t *private_key,
                     const uint8_t *message,
                     size_t message_size,
                     uint8_t *signature,
                     uECC_Curve curve) {
    return uECC_sign_recoverable_sha256(private_key, message, message_size,
                                        signature, 0, curve);
}
#endif

uECC_NOINLINE
int uECC_verify_sha256(const uint8_t *public_key,
                       const uint8_t *message,
                       size_t message_size,
                       const uint8_t *signature,
                       uECC_Curve curve) {
    uint8_t digest[uECC_SHA256_RESULT_SIZE];
    uECC_sha256_hash_message(message, message_size, digest);
    return uECC_verify(public_key, digest, uECC_SHA256_RESULT_SIZE, signature, curve);
}

#if uECC_SUPPORT_RECOVER_PUBKEY
uECC_NOINLINE
int uECC_recover_public_key_sha256(const uint8_t *message,
                                   size_t message_size,
                                   const uint8_t *signature,
                                   uint8_t recovery_id,
                                   uint8_t *public_key,
                                   uECC_Curve curve) {
    uint8_t digest[uECC_SHA256_RESULT_SIZE];
    uECC_sha256_hash_message(message, message_size, digest);
    return uECC_recover_public_key(digest, uECC_SHA256_RESULT_SIZE,
                                   signature, recovery_id, public_key, curve);
}

uECC_NOINLINE
int uECC_verify_recoverable_sha256(const uint8_t *public_key,
                                   const uint8_t *message,
                                   size_t message_size,
                                   const uint8_t *signature,
                                   uint8_t recovery_id,
                                   uECC_Curve curve) {
    uint8_t digest[uECC_SHA256_RESULT_SIZE];
    uECC_sha256_hash_message(message, message_size, digest);
    return uECC_verify_recoverable(public_key, digest, uECC_SHA256_RESULT_SIZE,
                                   signature, recovery_id, curve);
}
#endif
#endif /* uECC_HAS_ECDSA */

#undef uECC_SHA256_CTX_PTR
#undef sha256_read_u32_rom
#undef sha256_read_K
#undef sha256_read_IV
#undef uECC_SHA_SHARE_K
#undef uECC_SHA_SHARE_IV
#endif /* uECC_SUPPORTS_SHA256 */

#endif /* _UECC_SHA256_H_ */
