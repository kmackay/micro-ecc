/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */
/* Compact, constant-time FIPS 180-4 / RFC 6234 SHA-512 for Ed25519 and uECC_HashContext.
   Uses a rolling 16-word message schedule to minimize stack usage (~208 B ctx,
   ~200 B compression frame) and stores K[80] in PROGMEM on AVR.
   uECC_SHA512_COMPACT selects the internal 64-bit arithmetic representation:
     0 = native uint64_t (fastest on 32/64-bit and at L4+ on PIC18/PIC24/MSP430)
     1 = byte-oriented 8-bit (zero uint64_t: -11.2 KB & 31% faster on AVR; -3.5 KB on PIC18 L0-L3)
     2 = word-oriented 16-bit (zero uint64_t: -2.6 to -3.1 KB on MSP430 & PIC24 L0-L3) */

#ifndef _UECC_SHA512_H_
#define _UECC_SHA512_H_

#if uECC_NEED_BUILTIN_SHA512

#ifndef uECC_SHA512_COMPACT
    #define uECC_SHA512_COMPACT 0
#endif

#if (uECC_SHA512_COMPACT == 1) || (uECC_SHA512_COMPACT == 2)

#if (uECC_SHA512_COMPACT == 1)
    typedef uint8_t sha512_cell_t;
    #define SHA512_CELLS 8u
    #define SHA512_K64(hi, lo) \
        (uint8_t)((lo) & 0xFFu), (uint8_t)(((lo) >> 8) & 0xFFu), \
        (uint8_t)(((lo) >> 16) & 0xFFu), (uint8_t)(((lo) >> 24) & 0xFFu), \
        (uint8_t)((hi) & 0xFFu), (uint8_t)(((hi) >> 8) & 0xFFu), \
        (uint8_t)(((hi) >> 16) & 0xFFu), (uint8_t)(((hi) >> 24) & 0xFFu)
    #if (uECC_PLATFORM == uECC_avr)
        #define sha512_read_cell_rom(p) ((uint8_t)pgm_read_byte(p))
    #else
        #define sha512_read_cell_rom(p) (*(p))
    #endif
#else /* uECC_SHA512_COMPACT == 2 */
    typedef uint16_t sha512_cell_t;
    #define SHA512_CELLS 4u
    #define SHA512_K64(hi, lo) \
        (uint16_t)((lo) & 0xFFFFu), (uint16_t)(((lo) >> 16) & 0xFFFFu), \
        (uint16_t)((hi) & 0xFFFFu), (uint16_t)(((hi) >> 16) & 0xFFFFu)
    #if (uECC_PLATFORM == uECC_avr)
        #define sha512_read_cell_rom(p) ((uint16_t)pgm_read_word(p))
    #else
        #define sha512_read_cell_rom(p) (*(p))
    #endif
#endif

typedef struct {
    sha512_cell_t state[8][SHA512_CELLS]; /* little-endian 64-bit words */
    uint32_t blocks_lo;                   /* count of 128-byte compressed blocks */
    uint32_t blocks_hi;
    uint8_t buf[128];
    uint8_t buflen;
} uECC_sha512_builtin_ctx;

static const sha512_cell_t sha512_K[80u * SHA512_CELLS] uECC_COMB_PROGMEM = {
    SHA512_K64(0x428a2f98UL,0xd728ae22UL), SHA512_K64(0x71374491UL,0x23ef65cdUL),
    SHA512_K64(0xb5c0fbcfUL,0xec4d3b2fUL), SHA512_K64(0xe9b5dba5UL,0x8189dbbcUL),
    SHA512_K64(0x3956c25bUL,0xf348b538UL), SHA512_K64(0x59f111f1UL,0xb605d019UL),
    SHA512_K64(0x923f82a4UL,0xaf194f9bUL), SHA512_K64(0xab1c5ed5UL,0xda6d8118UL),
    SHA512_K64(0xd807aa98UL,0xa3030242UL), SHA512_K64(0x12835b01UL,0x45706fbeUL),
    SHA512_K64(0x243185beUL,0x4ee4b28cUL), SHA512_K64(0x550c7dc3UL,0xd5ffb4e2UL),
    SHA512_K64(0x72be5d74UL,0xf27b896fUL), SHA512_K64(0x80deb1feUL,0x3b1696b1UL),
    SHA512_K64(0x9bdc06a7UL,0x25c71235UL), SHA512_K64(0xc19bf174UL,0xcf692694UL),
    SHA512_K64(0xe49b69c1UL,0x9ef14ad2UL), SHA512_K64(0xefbe4786UL,0x384f25e3UL),
    SHA512_K64(0x0fc19dc6UL,0x8b8cd5b5UL), SHA512_K64(0x240ca1ccUL,0x77ac9c65UL),
    SHA512_K64(0x2de92c6fUL,0x592b0275UL), SHA512_K64(0x4a7484aaUL,0x6ea6e483UL),
    SHA512_K64(0x5cb0a9dcUL,0xbd41fbd4UL), SHA512_K64(0x76f988daUL,0x831153b5UL),
    SHA512_K64(0x983e5152UL,0xee66dfabUL), SHA512_K64(0xa831c66dUL,0x2db43210UL),
    SHA512_K64(0xb00327c8UL,0x98fb213fUL), SHA512_K64(0xbf597fc7UL,0xbeef0ee4UL),
    SHA512_K64(0xc6e00bf3UL,0x3da88fc2UL), SHA512_K64(0xd5a79147UL,0x930aa725UL),
    SHA512_K64(0x06ca6351UL,0xe003826fUL), SHA512_K64(0x14292967UL,0x0a0e6e70UL),
    SHA512_K64(0x27b70a85UL,0x46d22ffcUL), SHA512_K64(0x2e1b2138UL,0x5c26c926UL),
    SHA512_K64(0x4d2c6dfcUL,0x5ac42aedUL), SHA512_K64(0x53380d13UL,0x9d95b3dfUL),
    SHA512_K64(0x650a7354UL,0x8baf63deUL), SHA512_K64(0x766a0abbUL,0x3c77b2a8UL),
    SHA512_K64(0x81c2c92eUL,0x47edaee6UL), SHA512_K64(0x92722c85UL,0x1482353bUL),
    SHA512_K64(0xa2bfe8a1UL,0x4cf10364UL), SHA512_K64(0xa81a664bUL,0xbc423001UL),
    SHA512_K64(0xc24b8b70UL,0xd0f89791UL), SHA512_K64(0xc76c51a3UL,0x0654be30UL),
    SHA512_K64(0xd192e819UL,0xd6ef5218UL), SHA512_K64(0xd6990624UL,0x5565a910UL),
    SHA512_K64(0xf40e3585UL,0x5771202aUL), SHA512_K64(0x106aa070UL,0x32bbd1b8UL),
    SHA512_K64(0x19a4c116UL,0xb8d2d0c8UL), SHA512_K64(0x1e376c08UL,0x5141ab53UL),
    SHA512_K64(0x2748774cUL,0xdf8eeb99UL), SHA512_K64(0x34b0bcb5UL,0xe19b48a8UL),
    SHA512_K64(0x391c0cb3UL,0xc5c95a63UL), SHA512_K64(0x4ed8aa4aUL,0xe3418acbUL),
    SHA512_K64(0x5b9cca4fUL,0x7763e373UL), SHA512_K64(0x682e6ff3UL,0xd6b2b8a3UL),
    SHA512_K64(0x748f82eeUL,0x5defb2fcUL), SHA512_K64(0x78a5636fUL,0x43172f60UL),
    SHA512_K64(0x84c87814UL,0xa1f0ab72UL), SHA512_K64(0x8cc70208UL,0x1a6439ecUL),
    SHA512_K64(0x90befffaUL,0x23631e28UL), SHA512_K64(0xa4506cebUL,0xde82bde9UL),
    SHA512_K64(0xbef9a3f7UL,0xb2c67915UL), SHA512_K64(0xc67178f2UL,0xe372532bUL),
    SHA512_K64(0xca273eceUL,0xea26619cUL), SHA512_K64(0xd186b8c7UL,0x21c0c207UL),
    SHA512_K64(0xeada7dd6UL,0xcde0eb1eUL), SHA512_K64(0xf57d4f7fUL,0xee6ed178UL),
    SHA512_K64(0x06f067aaUL,0x72176fbaUL), SHA512_K64(0x0a637dc5UL,0xa2c898a6UL),
    SHA512_K64(0x113f9804UL,0xbef90daeUL), SHA512_K64(0x1b710b35UL,0x131c471bUL),
    SHA512_K64(0x28db77f5UL,0x23047d84UL), SHA512_K64(0x32caab7bUL,0x40c72493UL),
    SHA512_K64(0x3c9ebe0aUL,0x15c9bebcUL), SHA512_K64(0x431d67c4UL,0x9c100d4cUL),
    SHA512_K64(0x4cc5d4beUL,0xcb3e42b6UL), SHA512_K64(0x597f299cUL,0xfc657e2aUL),
    SHA512_K64(0x5fcb6fabUL,0x3ad6faecUL), SHA512_K64(0x6c44198cUL,0x4a475817UL)
};

static const sha512_cell_t sha512_IV[8u * SHA512_CELLS] uECC_COMB_PROGMEM = {
    SHA512_K64(0x6a09e667UL,0xf3bcc908UL), SHA512_K64(0xbb67ae85UL,0x84caa73bUL),
    SHA512_K64(0x3c6ef372UL,0xfe94f82bUL), SHA512_K64(0xa54ff53aUL,0x5f1d36f1UL),
    SHA512_K64(0x510e527fUL,0xade682d1UL), SHA512_K64(0x9b05688cUL,0x2b3e6c1fUL),
    SHA512_K64(0x1f83d9abUL,0xfb41bd6bUL), SHA512_K64(0x5be0cd19UL,0x137e2179UL)
};
#undef SHA512_K64

uECC_NOINLINE static void sha512_add64(sha512_cell_t dst[SHA512_CELLS],
                                       const sha512_cell_t src[SHA512_CELLS]) {
#if (uECC_SHA512_COMPACT == 1)
    uint16_t c = 0;
    uint8_t i;
    for (i = 0; i < 8u; ++i) {
        c = (uint16_t)(c + (uint16_t)dst[i] + (uint16_t)src[i]);
        dst[i] = (uint8_t)c;
        c >>= 8;
    }
#elif (uECC_PLATFORM == uECC_msp430) && uECC_HAVE_GNU_ASM
    __asm__ volatile (
        "add  0(%[s]), 0(%[d]) \n\t"
        "addc 2(%[s]), 2(%[d]) \n\t"
        "addc 4(%[s]), 4(%[d]) \n\t"
        "addc 6(%[s]), 6(%[d]) \n\t"
        : : [d] "r" (dst), [s] "r" (src) : "memory", "cc");
#else
    uint32_t c = 0;
    uint8_t i;
    for (i = 0; i < 4u; ++i) {
        c += (uint32_t)dst[i] + (uint32_t)src[i];
        dst[i] = (uint16_t)c;
        c >>= 16;
    }
#endif
}

uECC_NOINLINE static void sha512_copy64(sha512_cell_t dst[SHA512_CELLS],
                                        const sha512_cell_t src[SHA512_CELLS]) {
    uint8_t i;
    for (i = 0; i < SHA512_CELLS; ++i) {
        dst[i] = src[i];
    }
}

/* Rotate-right (is_shr == 0) or logical shift-right (is_shr == 1) by n bits and XOR into acc.
   Only public SHA-512 shift constants are passed for (n, is_shr). */
uECC_NOINLINE static void sha512_rotr_xor(sha512_cell_t acc[SHA512_CELLS],
                                          const sha512_cell_t in[SHA512_CELLS],
                                          uint8_t n,
                                          uint8_t is_shr) {
#if (uECC_SHA512_COMPACT == 1)
    uint8_t tmp[9];
    uint8_t by = (uint8_t)(n >> 3);
    uint8_t bi = (uint8_t)(n & 7u);
    uint8_t i;

    if (bi > 4u) {
        uint8_t lsh = (uint8_t)(8u - bi);
        if (is_shr) {
            /* Logical shift-right by 5..7 (SHA-512 uses 6, 7; by == 0):
               compute (in << (8 - bi)) in 9 bytes, then take bytes [1..8]. */
            for (i = 0; i < 8u; ++i) {
                tmp[i] = in[i];
            }
            tmp[8] = 0;
            while (lsh--) {
                uint8_t c = 0;
                for (i = 0; i < 9u; ++i) {
                    uint8_t nx = (uint8_t)(tmp[i] >> 7);
                    tmp[i] = (uint8_t)((uint8_t)(tmp[i] << 1) | c);
                    c = nx;
                }
            }
            for (i = 0; i < 8u; ++i) {
                acc[i] ^= tmp[i + 1u];
            }
            return;
        } else {
            uint8_t by1 = (uint8_t)((by + 1u) & 7u);
            for (i = 0; i < 8u; ++i) {
                tmp[i] = in[(i + by1) & 7u];
            }
            while (lsh--) {
                uint8_t c = (uint8_t)(tmp[7] >> 7);
                for (i = 0; i < 8u; ++i) {
                    uint8_t nx = (uint8_t)(tmp[i] >> 7);
                    tmp[i] = (uint8_t)((uint8_t)(tmp[i] << 1) | c);
                    c = nx;
                }
            }
        }
    } else {
        for (i = 0; i < 8u; ++i) {
            tmp[i] = in[(i + by) & 7u];
        }
        while (bi--) {
            uint8_t c = (uint8_t)(tmp[0] << 7);
            for (i = 8u; i-- > 0u; ) {
                uint8_t nx = (uint8_t)(tmp[i] << 7);
                tmp[i] = (uint8_t)((tmp[i] >> 1) | c);
                c = nx;
            }
        }
    }
    for (i = 0; i < 8u; ++i) {
        acc[i] ^= tmp[i];
    }
#else /* uECC_SHA512_COMPACT == 2 */
    uint16_t tmp[4];
    uint8_t wd = (uint8_t)(n >> 4);
    uint8_t bi = (uint8_t)(n & 15u);
    uint8_t i;

    for (i = 0; i < 4u; ++i) {
        tmp[i] = in[((unsigned)i + (unsigned)wd) & 3u];
    }
    if (bi) {
        uint8_t lsh = (uint8_t)(16u - bi);
        uint16_t top = is_shr ? 0u : tmp[0];
        for (i = 0; i < 3u; ++i) {
            tmp[i] = (uint16_t)((tmp[i] >> bi) | (uint16_t)(tmp[i + 1u] << lsh));
        }
        tmp[3] = (uint16_t)((tmp[3] >> bi) | (uint16_t)(top << lsh));
    }
    for (i = 0; i < 4u; ++i) {
        acc[i] ^= tmp[i];
    }
#endif
}

uECC_NOINLINE static void sha512_sigma3(sha512_cell_t out[SHA512_CELLS],
                                        const sha512_cell_t in[SHA512_CELLS],
                                        uint8_t r0,
                                        uint8_t r1,
                                        uint8_t r2,
                                        uint8_t is_shr) {
    uint8_t i;
    for (i = 0; i < SHA512_CELLS; ++i) {
        out[i] = 0;
    }
    sha512_rotr_xor(out, in, r0, 0);
    sha512_rotr_xor(out, in, r1, 0);
    sha512_rotr_xor(out, in, r2, is_shr);
}

uECC_NOINLINE static void sha512_compress(uECC_sha512_builtin_ctx *ctx, const uint8_t block[128]) {
    sha512_cell_t w[16][SHA512_CELLS];
    sha512_cell_t v[8][SHA512_CELLS];
    sha512_cell_t t1[SHA512_CELLS], t2[SHA512_CELLS], tmp[SHA512_CELLS];
    uint8_t i, j;

    for (i = 0; i < 16u; ++i) {
        const uint8_t *p = block + (unsigned)i * 8u;
#if (uECC_SHA512_COMPACT == 1)
        for (j = 0; j < 8u; ++j) {
            w[i][j] = p[7u - j];
        }
#else
        w[i][3] = (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
        w[i][2] = (uint16_t)(((uint16_t)p[2] << 8) | p[3]);
        w[i][1] = (uint16_t)(((uint16_t)p[4] << 8) | p[5]);
        w[i][0] = (uint16_t)(((uint16_t)p[6] << 8) | p[7]);
#endif
    }
    for (i = 0; i < 8u; ++i) {
        sha512_copy64(v[i], ctx->state[i]);
    }

    for (i = 0; i < 80u; ++i) {
        uint8_t idx = (uint8_t)(i & 15u);
        if (i >= 16u) {
            sha512_sigma3(t1, w[(i - 15u) & 15u], 1u, 8u, 7u, 1u);
            sha512_sigma3(t2, w[(i -  2u) & 15u], 19u, 61u, 6u, 1u);
            sha512_add64(w[idx], t1);
            sha512_add64(w[idx], w[(i - 7u) & 15u]);
            sha512_add64(w[idx], t2);
        }

        sha512_sigma3(t1, v[4], 14u, 18u, 41u, 0u);
        sha512_add64(t1, v[7]);
        for (j = 0; j < SHA512_CELLS; ++j) {
            tmp[j] = (sha512_cell_t)((v[4][j] & v[5][j]) ^ ((sha512_cell_t)(~v[4][j]) & v[6][j]));
        }
        sha512_add64(t1, tmp);
        {
            const sha512_cell_t *kp = sha512_K + (unsigned)i * SHA512_CELLS;
            for (j = 0; j < SHA512_CELLS; ++j) {
                tmp[j] = sha512_read_cell_rom(kp + j);
            }
        }
        sha512_add64(t1, tmp);
        sha512_add64(t1, w[idx]);

        sha512_sigma3(t2, v[0], 28u, 34u, 39u, 0u);
        for (j = 0; j < SHA512_CELLS; ++j) {
            tmp[j] = (sha512_cell_t)((v[0][j] & v[1][j]) ^
                                     (v[0][j] & v[2][j]) ^
                                     (v[1][j] & v[2][j]));
        }
        sha512_add64(t2, tmp);

        for (j = 7u; j > 0u; --j) {
            sha512_copy64(v[j], v[j - 1u]);
        }
        sha512_add64(v[4], t1);
        sha512_copy64(v[0], t1);
        sha512_add64(v[0], t2);
    }

    for (i = 0; i < 8u; ++i) {
        sha512_add64(ctx->state[i], v[i]);
    }
}

uECC_NOINLINE static void uECC_sha512_builtin_init(uECC_sha512_builtin_ctx *ctx) {
    uint8_t i, j;
    for (i = 0; i < 8u; ++i) {
        for (j = 0; j < SHA512_CELLS; ++j) {
            ctx->state[i][j] = sha512_read_cell_rom(sha512_IV + (unsigned)i * SHA512_CELLS + j);
        }
    }
    ctx->blocks_lo = 0;
    ctx->blocks_hi = 0;
    ctx->buflen = 0;
}

uECC_NOINLINE static void uECC_sha512_builtin_update(uECC_sha512_builtin_ctx *ctx,
                                                const uint8_t *data,
                                                size_t len) {
    if (len == 0) {
        return;
    }
    if (ctx->buflen > 0) {
        while (len > 0 && ctx->buflen < 128u) {
            ctx->buf[ctx->buflen++] = *data++;
            --len;
        }
        if (ctx->buflen == 128u) {
            sha512_compress(ctx, ctx->buf);
            ctx->buflen = 0;
            if (++ctx->blocks_lo == 0) {
                ++ctx->blocks_hi;
            }
        }
    }
    while (len >= 128u) {
        sha512_compress(ctx, data);
        data += 128u;
        len -= 128u;
        if (++ctx->blocks_lo == 0) {
            ++ctx->blocks_hi;
        }
    }
    while (len > 0) {
        ctx->buf[ctx->buflen++] = *data++;
        --len;
    }
}

uECC_NOINLINE static void uECC_sha512_builtin_final(uECC_sha512_builtin_ctx *ctx, uint8_t out[64]) {
    /* Total bits = (blocks * 128 + buflen) * 8 = blocks * 1024 + buflen * 8. */
    uint32_t w0 = (ctx->blocks_lo << 10) | ((uint32_t)ctx->buflen << 3);
    uint32_t w1 = (ctx->blocks_hi << 10) | (ctx->blocks_lo >> 22);
    uint32_t w2 = ctx->blocks_hi >> 22;
    uint8_t i;

    ctx->buf[ctx->buflen++] = 0x80u;
    if (ctx->buflen > 112u) {
        while (ctx->buflen < 128u) {
            ctx->buf[ctx->buflen++] = 0;
        }
        sha512_compress(ctx, ctx->buf);
        ctx->buflen = 0;
    }
    while (ctx->buflen < 112u) {
        ctx->buf[ctx->buflen++] = 0;
    }
    ctx->buf[112] = 0; ctx->buf[113] = 0; ctx->buf[114] = 0; ctx->buf[115] = 0;
    ctx->buf[116] = (uint8_t)(w2 >> 24); ctx->buf[117] = (uint8_t)(w2 >> 16);
    ctx->buf[118] = (uint8_t)(w2 >>  8); ctx->buf[119] = (uint8_t)w2;
    ctx->buf[120] = (uint8_t)(w1 >> 24); ctx->buf[121] = (uint8_t)(w1 >> 16);
    ctx->buf[122] = (uint8_t)(w1 >>  8); ctx->buf[123] = (uint8_t)w1;
    ctx->buf[124] = (uint8_t)(w0 >> 24); ctx->buf[125] = (uint8_t)(w0 >> 16);
    ctx->buf[126] = (uint8_t)(w0 >>  8); ctx->buf[127] = (uint8_t)w0;
    sha512_compress(ctx, ctx->buf);

    for (i = 0; i < 8u; ++i) {
        uint8_t *p = out + (unsigned)i * 8u;
#if (uECC_SHA512_COMPACT == 1)
        uint8_t j;
        for (j = 0; j < 8u; ++j) {
            p[j] = ctx->state[i][7u - j];
        }
#else
        p[0] = (uint8_t)(ctx->state[i][3] >> 8); p[1] = (uint8_t)ctx->state[i][3];
        p[2] = (uint8_t)(ctx->state[i][2] >> 8); p[3] = (uint8_t)ctx->state[i][2];
        p[4] = (uint8_t)(ctx->state[i][1] >> 8); p[5] = (uint8_t)ctx->state[i][1];
        p[6] = (uint8_t)(ctx->state[i][0] >> 8); p[7] = (uint8_t)ctx->state[i][0];
#endif
    }
}

#undef SHA512_CELLS
#undef sha512_read_cell_rom

#else /* uECC_SHA512_COMPACT == 0: native uint64_t */

typedef struct {
    uint64_t state[8];
    uint64_t total_bytes;
    uint8_t buf[128];
    uint8_t buflen;
} uECC_sha512_builtin_ctx;

static const uint64_t sha512_K[80] uECC_COMB_PROGMEM = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static const uint64_t sha512_IV[8] uECC_COMB_PROGMEM = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static uint64_t sha512_read_u64_rom(const uint64_t *p) {
#if (uECC_PLATFORM == uECC_avr)
    uint32_t lo = pgm_read_dword((const uint8_t *)p);
    uint32_t hi = pgm_read_dword((const uint8_t *)p + 4);
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#else
    return *p;
#endif
}

static uint64_t sha512_rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}

static uint64_t sha512_load_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] <<  8) |  (uint64_t)p[7];
}

static void sha512_store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >>  8); p[7] = (uint8_t)v;
}

uECC_NOINLINE static void sha512_compress(uint64_t state[8], const uint8_t block[128]) {
    uint64_t w[16];
    uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint64_t e = state[4], f = state[5], g = state[6], h = state[7];
    unsigned i;

    for (i = 0; i < 16u; ++i) {
        w[i] = sha512_load_be64(block + i * 8u);
    }

    for (i = 0; i < 80u; ++i) {
        uint64_t wi;
        uint64_t S1, ch, temp1, S0, maj, temp2;

        if (i < 16u) {
            wi = w[i];
        } else {
            uint64_t w15 = w[(i - 15u) & 15u];
            uint64_t w2  = w[(i -  2u) & 15u];
            uint64_t s0 = sha512_rotr64(w15, 1) ^ sha512_rotr64(w15, 8) ^ (w15 >> 7);
            uint64_t s1 = sha512_rotr64(w2, 19) ^ sha512_rotr64(w2, 61) ^ (w2 >> 6);
            wi = w[i & 15u] + s0 + w[(i - 7u) & 15u] + s1;
            w[i & 15u] = wi;
        }

        S1 = sha512_rotr64(e, 14) ^ sha512_rotr64(e, 18) ^ sha512_rotr64(e, 41);
        ch = (e & f) ^ ((~e) & g);
        temp1 = h + S1 + ch + sha512_read_u64_rom(&sha512_K[i]) + wi;
        S0 = sha512_rotr64(a, 28) ^ sha512_rotr64(a, 34) ^ sha512_rotr64(a, 39);
        maj = (a & b) ^ (a & c) ^ (b & c);
        temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

uECC_NOINLINE static void uECC_sha512_builtin_init(uECC_sha512_builtin_ctx *ctx) {
    unsigned i;
    for (i = 0; i < 8u; ++i) {
        ctx->state[i] = sha512_read_u64_rom(&sha512_IV[i]);
    }
    ctx->total_bytes = 0;
    ctx->buflen = 0;
}

uECC_NOINLINE static void uECC_sha512_builtin_update(uECC_sha512_builtin_ctx *ctx,
                                                const uint8_t *data,
                                                size_t len) {
    if (len == 0) {
        return;
    }
    ctx->total_bytes += (uint64_t)len;
    if (ctx->buflen > 0) {
        while (len > 0 && ctx->buflen < 128u) {
            ctx->buf[ctx->buflen++] = *data++;
            --len;
        }
        if (ctx->buflen == 128u) {
            sha512_compress(ctx->state, ctx->buf);
            ctx->buflen = 0;
        }
    }
    while (len >= 128u) {
        sha512_compress(ctx->state, data);
        data += 128u;
        len -= 128u;
    }
    while (len > 0) {
        ctx->buf[ctx->buflen++] = *data++;
        --len;
    }
}

uECC_NOINLINE static void uECC_sha512_builtin_final(uECC_sha512_builtin_ctx *ctx, uint8_t out[64]) {
    uint64_t bit_hi = ctx->total_bytes >> 61;
    uint64_t bit_lo = ctx->total_bytes << 3;
    unsigned i;

    ctx->buf[ctx->buflen++] = 0x80u;
    if (ctx->buflen > 112u) {
        while (ctx->buflen < 128u) {
            ctx->buf[ctx->buflen++] = 0;
        }
        sha512_compress(ctx->state, ctx->buf);
        ctx->buflen = 0;
    }
    while (ctx->buflen < 112u) {
        ctx->buf[ctx->buflen++] = 0;
    }
    sha512_store_be64(ctx->buf + 112u, bit_hi);
    sha512_store_be64(ctx->buf + 120u, bit_lo);
    sha512_compress(ctx->state, ctx->buf);

    for (i = 0; i < 8u; ++i) {
        sha512_store_be64(out + i * 8u, ctx->state[i]);
    }
}

#endif /* uECC_SHA512_COMPACT */

#endif /* uECC_NEED_BUILTIN_SHA512 */

#if uECC_SUPPORTS_ed25519
#if uECC_ED25519_BUILTIN_SHA512
typedef uECC_sha512_builtin_ctx ed25519_sha512_ctx;
#define ed25519_sha512_init(ctx)             uECC_sha512_builtin_init((ctx))
#define ed25519_sha512_update(ctx, d, l)     uECC_sha512_builtin_update((ctx), (d), (l))
#define ed25519_sha512_final(ctx, out)       uECC_sha512_builtin_final((ctx), (out))
#else /* !uECC_ED25519_BUILTIN_SHA512 */
typedef struct {
    uint64_t align[(uECC_SHA512_CTX_SIZE + 7u) / 8u];
} ed25519_sha512_ctx;

#define ed25519_sha512_init(ctx)             uECC_sha512_init((ctx))
#define ed25519_sha512_update(ctx, d, l)     uECC_sha512_update((ctx), (d), (l))
#define ed25519_sha512_final(ctx, out)       uECC_sha512_final((ctx), (out))
#endif /* uECC_ED25519_BUILTIN_SHA512 */
#endif /* uECC_SUPPORTS_ed25519 */

#if uECC_SUPPORTS_SHA512
typedef char uECC_sha512_ctx_size_check[
    (sizeof(((uECC_SHA512_HashContext *)0)->state_buf) >= sizeof(uECC_sha512_builtin_ctx)) ? 1 : -1];

/* Keep the function-pointer thunks free of local variables (PIC18 XC8 v3.10). */
static void uECC_sha512_hc_init(const uECC_HashContext *base) {
    uECC_sha512_builtin_init(
        (uECC_sha512_builtin_ctx *)(void *)((uECC_SHA512_HashContext *)base)->state_buf);
}

static void uECC_sha512_hc_update(const uECC_HashContext *base,
                                  const uint8_t *message,
                                  unsigned message_size) {
    uECC_sha512_builtin_update(
        (uECC_sha512_builtin_ctx *)(void *)((uECC_SHA512_HashContext *)base)->state_buf,
        message, (size_t)message_size);
}

static void uECC_sha512_hc_finish(const uECC_HashContext *base, uint8_t *hash_result) {
    uECC_sha512_builtin_final(
        (uECC_sha512_builtin_ctx *)(void *)((uECC_SHA512_HashContext *)base)->state_buf,
        hash_result);
}

void uECC_SHA512_HashContext_init(uECC_SHA512_HashContext *ctx) {
    ctx->uECC.init_hash = &uECC_sha512_hc_init;
    ctx->uECC.update_hash = &uECC_sha512_hc_update;
    ctx->uECC.finish_hash = &uECC_sha512_hc_finish;
    ctx->uECC.block_size = uECC_SHA512_BLOCK_SIZE;
    ctx->uECC.result_size = uECC_SHA512_RESULT_SIZE;
    ctx->uECC.tmp = ctx->tmp;
    uECC_sha512_builtin_init((uECC_sha512_builtin_ctx *)(void *)ctx->state_buf);
}

#if uECC_HAS_ECDSA
uECC_NOINLINE static void uECC_sha512_hash_message(const uint8_t *message,
                                                   size_t message_size,
                                                   uint8_t digest[uECC_SHA512_RESULT_SIZE]) {
    uECC_sha512_builtin_ctx ctx;
    uECC_sha512_builtin_init(&ctx);
    uECC_sha512_builtin_update(&ctx, message, message_size);
    uECC_sha512_builtin_final(&ctx, digest);
}

#if uECC_SUPPORT_RECOVER_PUBKEY
int uECC_sign_recoverable_sha512(const uint8_t *private_key,
                                 const uint8_t *message,
                                 size_t message_size,
                                 uint8_t *signature,
                                 uint8_t *recovery_id,
                                 uECC_Curve curve) {
#else
int uECC_sign_sha512(const uint8_t *private_key,
                     const uint8_t *message,
                     size_t message_size,
                     uint8_t *signature,
                     uECC_Curve curve) {
#endif
#if (uECC_PLATFORM == uECC_pic18)
    /* XC8's compiled stack limits a single function's locals to one 256-byte bank.
       PIC18 builds are already documented as non-reentrant. */
    static uECC_SHA512_HashContext ctx;
#else
    uECC_SHA512_HashContext ctx;
#endif
    uint8_t digest[uECC_SHA512_RESULT_SIZE];
    int ok;

    uECC_SHA512_HashContext_init(&ctx);
    uECC_sha512_builtin_update((uECC_sha512_builtin_ctx *)(void *)ctx.state_buf,
                               message, message_size);
    uECC_sha512_builtin_final((uECC_sha512_builtin_ctx *)(void *)ctx.state_buf, digest);
    uECC_digest_to_api_order(digest, uECC_SHA512_RESULT_SIZE, curve);
#if uECC_SUPPORT_RECOVER_PUBKEY
    ok = uECC_sign_deterministic_recoverable(private_key, digest, uECC_SHA512_RESULT_SIZE,
                                             &ctx.uECC, signature, recovery_id, curve);
#else
    ok = uECC_sign_deterministic(private_key, digest, uECC_SHA512_RESULT_SIZE,
                                 &ctx.uECC, signature, curve);
#endif
    uECC_wipe_bytes(&ctx, sizeof(ctx));
    return ok;
}

#if uECC_SUPPORT_RECOVER_PUBKEY
int uECC_sign_sha512(const uint8_t *private_key,
                     const uint8_t *message,
                     size_t message_size,
                     uint8_t *signature,
                     uECC_Curve curve) {
    return uECC_sign_recoverable_sha512(private_key, message, message_size,
                                        signature, 0, curve);
}
#endif

int uECC_verify_sha512(const uint8_t *public_key,
                       const uint8_t *message,
                       size_t message_size,
                       const uint8_t *signature,
                       uECC_Curve curve) {
    uint8_t digest[uECC_SHA512_RESULT_SIZE];
    uECC_sha512_hash_message(message, message_size, digest);
    uECC_digest_to_api_order(digest, uECC_SHA512_RESULT_SIZE, curve);
    return uECC_verify(public_key, digest, uECC_SHA512_RESULT_SIZE, signature, curve);
}

#if uECC_SUPPORT_RECOVER_PUBKEY
int uECC_recover_public_key_sha512(const uint8_t *message,
                                   size_t message_size,
                                   const uint8_t *signature,
                                   uint8_t recovery_id,
                                   uint8_t *public_key,
                                   uECC_Curve curve) {
    uint8_t digest[uECC_SHA512_RESULT_SIZE];
    uECC_sha512_hash_message(message, message_size, digest);
    uECC_digest_to_api_order(digest, uECC_SHA512_RESULT_SIZE, curve);
    return uECC_recover_public_key(digest, uECC_SHA512_RESULT_SIZE,
                                   signature, recovery_id, public_key, curve);
}
#endif
#endif /* uECC_HAS_ECDSA */
#endif /* uECC_SUPPORTS_SHA512 */

#endif /* _UECC_SHA512_H_ */
