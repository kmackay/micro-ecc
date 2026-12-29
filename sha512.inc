/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */
/* Compact, constant-time FIPS 180-4 / RFC 6234 SHA-512 for Ed25519 and uECC_HashContext.
   Uses a rolling 16-word message schedule to minimize stack usage (~208 B ctx,
   ~200 B compression frame) and stores K[80] and IV[8] in PROGMEM on AVR.
   uECC_SHA_COMPACT selects the internal 64-bit arithmetic representation:
     0 = fast native uint64_t (32-bit L3+, 64-bit all levels, PIC18/PIC24 L4+, MSP430 CT=0 L4+)
     1 = byte-oriented 8-bit (zero uint64_t: -11.0 KB & 27% faster on AVR; -3.5 KB on PIC18 L0-L3)
     2 = word-oriented 16-bit (zero uint64_t: -2.6 to -3.1 KB on MSP430 L0-L3/CT=1 & PIC24 L0-L3)
     3 = compact 32-bit uint64_t (out-of-line 32-bit-split rotates + v[8]; 32-bit L0-L2) */

#ifndef _UECC_SHA512_H_
#define _UECC_SHA512_H_

#if uECC_NEED_BUILTIN_SHA512

#ifndef uECC_SHA_COMPACT
    #define uECC_SHA_COMPACT 0
#endif

#if (uECC_SHA_COMPACT == 1) || (uECC_SHA_COMPACT == 2)

#if (uECC_SHA_COMPACT == 1)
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
#else /* uECC_SHA_COMPACT == 2 */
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

#if uECC_SUPPORTS_SHA512
#if (uECC_SHA_COMPACT == 1)
typedef uECC_SHA512_State8 uECC_sha512_builtin_ctx;
#else
typedef uECC_SHA512_State16 uECC_sha512_builtin_ctx;
#endif
#else
typedef struct {
    sha512_cell_t state[8][SHA512_CELLS]; /* little-endian 64-bit words */
    uint32_t blocks_lo;                   /* count of 128-byte compressed blocks */
    uint32_t blocks_hi;
    uint8_t buf[128];
    uint8_t buflen;
} uECC_sha512_builtin_ctx;
#endif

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

#if uECC_SUPPORTS_SHA256
/* Read the upper 32 bits of sha512_K[idx] or sha512_IV[idx] for FIPS 180-4 SHA-256 table sharing
   (sha256_K[0..63] == upper 32 bits of sha512_K[0..63]; sha256_IV[0..7] == upper 32 bits of sha512_IV[0..7]). */
uECC_NOINLINE uECC_MAYBE_UNUSED static uint32_t sha512_read_hi32_rom(const sha512_cell_t *tbl, unsigned idx) {
#if (uECC_SHA_COMPACT == 1)
    const sha512_cell_t *p = tbl + idx * 8u + 4u;
    return ((uint32_t)sha512_read_cell_rom(p + 0u)) |
           ((uint32_t)sha512_read_cell_rom(p + 1u) << 8) |
           ((uint32_t)sha512_read_cell_rom(p + 2u) << 16) |
           ((uint32_t)sha512_read_cell_rom(p + 3u) << 24);
#else /* uECC_SHA_COMPACT == 2 */
    const sha512_cell_t *p = tbl + idx * 4u + 2u;
    uint32_t k = ((uint32_t)sha512_read_cell_rom(p + 0u)) |
                 ((uint32_t)sha512_read_cell_rom(p + 1u) << 16);
#if (uECC_PLATFORM == uECC_msp430) && uECC_HAVE_GNU_ASM
    __asm__("" : "+r" (k));
#endif
    return k;
#endif
}
#define uECC_SHA512_HAS_HI32_ROM 1
#endif

#if !asm_sha512_compress || asm_sha512_need_c_fallback
uECC_NOINLINE static void sha512_add64(sha512_cell_t dst[SHA512_CELLS],
                                       const sha512_cell_t src[SHA512_CELLS]) {
#if (uECC_SHA_COMPACT == 1)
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
#if (uECC_SHA_COMPACT == 1)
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
                tmp[i] = in[((unsigned)i + (unsigned)by1) & 7u];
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
            tmp[i] = in[((unsigned)i + (unsigned)by) & 7u];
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
#else /* uECC_SHA_COMPACT == 2 */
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
#if (uECC_SHA_COMPACT == 1)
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

#if uECC_SHA_OPT
        {
            /* Circular state indexing + in-place accumulation into dead v[ih]:
               eliminates all 8 sha512_copy64 calls per round (640 copies/block).
               base returns to 0 after 80 rounds (80 % 8 == 0). */
            uint8_t base = (uint8_t)((0u - (unsigned)i) & 7u);
            uint8_t ia = base;
            uint8_t ib = (uint8_t)((base + 1u) & 7u);
            uint8_t ic = (uint8_t)((base + 2u) & 7u);
            uint8_t id = (uint8_t)((base + 3u) & 7u);
            uint8_t ie = (uint8_t)((base + 4u) & 7u);
            uint8_t if_ = (uint8_t)((base + 5u) & 7u);
            uint8_t ig = (uint8_t)((base + 6u) & 7u);
            uint8_t ih = (uint8_t)((base + 7u) & 7u);

            sha512_sigma3(t1, v[ie], 14u, 18u, 41u, 0u);
            sha512_add64(v[ih], t1);
            for (j = 0; j < SHA512_CELLS; ++j) {
                tmp[j] = (sha512_cell_t)(v[ig][j] ^ (v[ie][j] & (v[if_][j] ^ v[ig][j])));
            }
            sha512_add64(v[ih], tmp);
            {
                const sha512_cell_t *kp = sha512_K + (unsigned)i * SHA512_CELLS;
                for (j = 0; j < SHA512_CELLS; ++j) {
                    tmp[j] = sha512_read_cell_rom(kp + j);
                }
            }
            sha512_add64(v[ih], tmp);
            sha512_add64(v[ih], w[idx]);
            sha512_add64(v[id], v[ih]); /* new e = d + temp1 */

            sha512_sigma3(t2, v[ia], 28u, 34u, 39u, 0u);
            for (j = 0; j < SHA512_CELLS; ++j) {
                tmp[j] = (sha512_cell_t)((v[ia][j] & v[ib][j]) |
                                         (v[ic][j] & (v[ia][j] | v[ib][j])));
            }
            sha512_add64(t2, tmp);
            sha512_add64(v[ih], t2); /* new a = temp1 + temp2 */
        }
#else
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
#endif
    }

    for (i = 0; i < 8u; ++i) {
        sha512_add64(ctx->state[i], v[i]);
    }
}
#endif /* !asm_sha512_compress || asm_sha512_need_c_fallback */

#if asm_sha512_compress
static void sha512_compress(uECC_sha512_builtin_ctx *ctx, const uint8_t block[128]) {
    uECC_EMBEDDED_SHA512_COMPRESS((void *)ctx->state, block, (const void *)sha512_K);
}
#endif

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
    while (len > 0) {
        ctx->buf[ctx->buflen++] = *data++;
        --len;
        if (ctx->buflen == 128u) {
            sha512_compress(ctx, ctx->buf);
            ctx->buflen = 0;
            if (++ctx->blocks_lo == 0) {
                ++ctx->blocks_hi;
            }
        }
    }
}

uECC_NOINLINE static void uECC_sha512_builtin_final(uECC_sha512_builtin_ctx *ctx, uint8_t out[64]) {
    /* Total bits = (blocks * 128 + buflen) * 8 = blocks * 1024 + buflen * 8. */
    uint32_t lw[4];
    uint8_t len_be[16];
    uint8_t pad = 0x80u;
    uint8_t i;

    lw[0] = 0;
    lw[1] = ctx->blocks_hi >> 22;
    lw[2] = (ctx->blocks_hi << 10) | (ctx->blocks_lo >> 22);
    lw[3] = (ctx->blocks_lo << 10) | ((uint32_t)ctx->buflen << 3);
    for (i = 0; i < 4u; ++i) {
        uint32_t w = lw[i];
        uint8_t j;
        for (j = 4u; j-- > 0u; ) {
            len_be[(unsigned)i * 4u + j] = (uint8_t)w;
            w >>= 8;
        }
    }

    uECC_sha512_builtin_update(ctx, &pad, 1u);
    pad = 0;
    while (ctx->buflen != 112u) {
        uECC_sha512_builtin_update(ctx, &pad, 1u);
    }
    uECC_sha512_builtin_update(ctx, len_be, 16u);

    for (i = 0; i < 8u; ++i) {
        uint8_t *p = out + (unsigned)i * 8u;
#if (uECC_SHA_COMPACT == 1)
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

#else /* uECC_SHA_COMPACT == 0 or 3: native uint64_t */

#if uECC_SUPPORTS_SHA512
typedef uECC_SHA512_State64 uECC_sha512_builtin_ctx;
#else
typedef struct {
    uint64_t state[8];
    uint64_t total_bytes;
    uint8_t buf[128];
    uint8_t buflen;
} uECC_sha512_builtin_ctx;
#endif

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

#if uECC_SUPPORTS_SHA256
uECC_MAYBE_UNUSED static uint32_t sha512_read_hi32_rom(const uint64_t *tbl, unsigned idx) {
#if (uECC_PLATFORM == uECC_avr)
    return pgm_read_dword((const uint8_t *)&tbl[idx] + 4);
#elif (uECC_PLATFORM == uECC_msp430) && uECC_HAVE_GNU_ASM
    uint32_t k = (uint32_t)(tbl[idx] >> 32);
    __asm__("" : "+r" (k));
    return k;
#else
    return (uint32_t)(tbl[idx] >> 32);
#endif
}
#define uECC_SHA512_HAS_HI32_ROM 1
#endif

#if !asm_sha512_compress || asm_sha512_need_c_fallback
#if (uECC_SHA_COMPACT == 3)
/* 32-bit-split 64-bit rotate/shift by public FIPS 180-4 constant n (avoids libgcc
   64-bit variable-shift helpers and eliminates 10 inlined 64-bit rotates). */
uECC_NOINLINE static uint64_t sha512_rotshr64(uint64_t x, uint8_t n, uint8_t is_shr) {
    uint32_t lo = (uint32_t)x;
    uint32_t hi = (uint32_t)(x >> 32);
    if (n >= 32u) {
        uint32_t t = lo;
        lo = hi;
        hi = is_shr ? 0u : t;
        n = (uint8_t)(n - 32u);
    }
    if (n) {
        uint32_t shl = (uint32_t)(32u - n);
        uint32_t nlo = (lo >> n) | (hi << shl);
        uint32_t nhi = (hi >> n) | (is_shr ? 0u : (lo << shl));
        lo = nlo;
        hi = nhi;
    }
    return ((uint64_t)hi << 32) | lo;
}

uECC_NOINLINE static uint64_t sha512_sigma3(uint64_t x,
                                            uint8_t r0,
                                            uint8_t r1,
                                            uint8_t r2,
                                            uint8_t is_shr) {
    return sha512_rotshr64(x, r0, 0) ^ sha512_rotshr64(x, r1, 0) ^ sha512_rotshr64(x, r2, is_shr);
}

static uint64_t sha512_load_be64(const uint8_t *p) {
#if uECC_RV_HAS_ZBB && (!defined(__BYTE_ORDER__) || (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__))
    /* block is always ctx->buf (offset 72 in 8B-aligned uECC_SHA512_State64). */
#if (uECC_PLATFORM == uECC_riscv64)
    uint64_t v;
    __asm__("ld %0, 0(%1)\n\trev8 %0, %0"
            : "=&r"(v) : "r"(p), "m"(*(const uint8_t (*)[8])p));
    return v;
#else
    uint32_t hi, lo;
    __asm__("lw %0, 0(%2)\n\trev8 %0, %0\n\tlw %1, 4(%2)\n\trev8 %1, %1"
            : "=&r"(hi), "=&r"(lo) : "r"(p), "m"(*(const uint8_t (*)[8])p));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#endif
#else
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < 8u; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
#endif
}
#else
#if uECC_RV_HAS_ZBB && (uECC_PLATFORM == uECC_riscv64)
static __inline__ __attribute__((always_inline)) uint64_t sha512_rotr64(uint64_t x, unsigned n) {
    uint64_t r;
    __asm__("rori %0, %1, %2" : "=r"(r) : "r"(x), "I"(n));
    return r;
}
#else
static uint64_t sha512_rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}
#endif

static uint64_t sha512_load_be64(const uint8_t *p) {
#if uECC_RV_HAS_ZBB && (!defined(__BYTE_ORDER__) || (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__))
    /* block is always ctx->buf (offset 72 in 8B-aligned uECC_SHA512_State64). */
#if (uECC_PLATFORM == uECC_riscv64)
    uint64_t v;
    __asm__("ld %0, 0(%1)\n\trev8 %0, %0"
            : "=&r"(v) : "r"(p), "m"(*(const uint8_t (*)[8])p));
    return v;
#else
    uint32_t hi, lo;
    __asm__("lw %0, 0(%2)\n\trev8 %0, %0\n\tlw %1, 4(%2)\n\trev8 %1, %1"
            : "=&r"(hi), "=&r"(lo) : "r"(p), "m"(*(const uint8_t (*)[8])p));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
#endif
#else
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] <<  8) |  (uint64_t)p[7];
#endif
}
#endif

#if uECC_RV_HAS_ZBB && (uECC_PLATFORM == uECC_riscv64)
static __inline__ __attribute__((always_inline)) uint64_t sha512_ch_zbb(uint64_t e,
                                                                        uint64_t f,
                                                                        uint64_t g) {
    uint64_t t;
    __asm__("andn %0, %2, %1" : "=r"(t) : "r"(e), "r"(g));
    return (e & f) ^ t;
}
#endif

#endif /* !asm_sha512_compress || asm_sha512_need_c_fallback */

uECC_NOINLINE static void sha512_store_be64(uint8_t *p, uint64_t v) {
    unsigned i;
    for (i = 8u; i-- > 0u; ) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

#if !asm_sha512_compress || asm_sha512_need_c_fallback
#if asm_sha512_need_c_fallback
uECC_CT_NOINLINE static void sha512_compress_c(uint64_t state[8], const uint8_t block[128]) {
#else
uECC_NOINLINE static void sha512_compress(uint64_t state[8], const uint8_t block[128]) {
#endif
    uint64_t w[16];
#if (uECC_SHA_COMPACT == 3)
    uint64_t v[8];
#else
    uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint64_t e = state[4], f = state[5], g = state[6], h = state[7];
#endif
    unsigned i;

    for (i = 0; i < 16u; ++i) {
        w[i] = sha512_load_be64(block + i * 8u);
    }
#if (uECC_SHA_COMPACT == 3)
    for (i = 0; i < 8u; ++i) {
        v[i] = state[i];
    }
#endif

    for (i = 0; i < 80u; ++i) {
        uint64_t wi;
        uint64_t S1, ch, temp1, S0, maj, temp2;

        if (i < 16u) {
            wi = w[i];
        } else {
            uint64_t w15 = w[(i - 15u) & 15u];
            uint64_t w2  = w[(i -  2u) & 15u];
#if (uECC_SHA_COMPACT == 3)
            uint64_t s0 = sha512_sigma3(w15,  1u,  8u, 7u, 1u);
            uint64_t s1 = sha512_sigma3(w2,  19u, 61u, 6u, 1u);
#else
            uint64_t s0 = sha512_rotr64(w15, 1) ^ sha512_rotr64(w15, 8) ^ (w15 >> 7);
            uint64_t s1 = sha512_rotr64(w2, 19) ^ sha512_rotr64(w2, 61) ^ (w2 >> 6);
#endif
            wi = w[i & 15u] + s0 + w[(i - 7u) & 15u] + s1;
            w[i & 15u] = wi;
        }

#if (uECC_SHA_COMPACT == 3)
        {
#if uECC_SHA_OPT
            unsigned base = (0u - i) & 7u;
            unsigned ia = base;
            unsigned ib = (base + 1u) & 7u;
            unsigned ic = (base + 2u) & 7u;
            unsigned id = (base + 3u) & 7u;
            unsigned ie = (base + 4u) & 7u;
            unsigned if_ = (base + 5u) & 7u;
            unsigned ig = (base + 6u) & 7u;
            unsigned ih = (base + 7u) & 7u;
            S1 = sha512_sigma3(v[ie], 14u, 18u, 41u, 0u);
#if uECC_RV_HAS_ZBB && (uECC_PLATFORM == uECC_riscv64)
            ch = sha512_ch_zbb(v[ie], v[if_], v[ig]);
#elif (uECC_PLATFORM == uECC_arm) || (uECC_PLATFORM == uECC_arm_thumb) || \
      (uECC_PLATFORM == uECC_arm_thumb2) || (uECC_PLATFORM == uECC_arm64) || \
      (uECC_PLATFORM == uECC_msp430)
            ch = (v[ie] & v[if_]) ^ ((~v[ie]) & v[ig]);
#else
            ch = v[ig] ^ (v[ie] & (v[if_] ^ v[ig]));
#endif
            temp1 = v[ih] + S1 + ch + sha512_read_u64_rom(&sha512_K[i]) + wi;
            S0 = sha512_sigma3(v[ia], 28u, 34u, 39u, 0u);
            maj = (v[ia] & v[ib]) | (v[ic] & (v[ia] | v[ib]));
            temp2 = S0 + maj;

            v[id] += temp1;
            v[ih] = temp1 + temp2;
#else
            unsigned j;
            S1 = sha512_sigma3(v[4], 14u, 18u, 41u, 0u);
#if uECC_RV_HAS_ZBB && (uECC_PLATFORM == uECC_riscv64)
            ch = sha512_ch_zbb(v[4], v[5], v[6]);
#else
            ch = (v[4] & v[5]) ^ ((~v[4]) & v[6]);
#endif
            temp1 = v[7] + S1 + ch + sha512_read_u64_rom(&sha512_K[i]) + wi;
            S0 = sha512_sigma3(v[0], 28u, 34u, 39u, 0u);
            maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            temp2 = S0 + maj;

            for (j = 7u; j > 0u; --j) {
                v[j] = v[j - 1u];
            }
            v[4] += temp1;
            v[0] = temp1 + temp2;
#endif
        }
#else
        S1 = sha512_rotr64(e, 14) ^ sha512_rotr64(e, 18) ^ sha512_rotr64(e, 41);
#if uECC_RV_HAS_ZBB && (uECC_PLATFORM == uECC_riscv64)
        ch = sha512_ch_zbb(e, f, g);
#elif uECC_SHA_OPT && (uECC_PLATFORM != uECC_arm) && (uECC_PLATFORM != uECC_arm_thumb) && \
      (uECC_PLATFORM != uECC_arm_thumb2) && (uECC_PLATFORM != uECC_arm64) && \
      (uECC_PLATFORM != uECC_msp430)
        ch = g ^ (e & (f ^ g));
#else
        ch = (e & f) ^ ((~e) & g);
#endif
        temp1 = h + S1 + ch + sha512_read_u64_rom(&sha512_K[i]) + wi;
        S0 = sha512_rotr64(a, 28) ^ sha512_rotr64(a, 34) ^ sha512_rotr64(a, 39);
#if uECC_SHA_OPT
        maj = (b & c) | (a & (b | c));
#else
        maj = (a & b) ^ (a & c) ^ (b & c);
#endif
        temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
#endif
    }

#if (uECC_SHA_COMPACT == 3)
    for (i = 0; i < 8u; ++i) {
        state[i] += v[i];
    }
#else
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
#endif
}
#endif /* !asm_sha512_compress || asm_sha512_need_c_fallback */

#if asm_sha512_compress
static void sha512_compress(uint64_t state[8], const uint8_t block[128]) {
#if uECC_ARM64_SHA_ASM
#if uECC_ARM64_STATIC_SHA512
    arm64_sha512_compress_hw(state, block, sha512_K);
#else
    if (uECC_ARM64_HAS_SHA512()) {
        arm64_sha512_compress_hw(state, block, sha512_K);
        return;
    }
    sha512_compress_c(state, block);
#endif
#elif defined(uECC_EMBEDDED_SHA512_COMPRESS)
    uECC_EMBEDDED_SHA512_COMPRESS((void *)state, block, (const void *)sha512_K);
#else
    x64_sha512_compress(state, block, sha512_K);
#endif
}
#endif /* asm_sha512_compress */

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
    ctx->total_bytes += (uint64_t)len;
#if uECC_USE_X64_SHA512_OPT
    {
        unsigned b = ctx->buflen & 127u;
        if (b != 0u) {
            unsigned need = 128u - b;
            if (len < (size_t)need) {
                while (len > 0u) {
                    ctx->buf[b++] = *data++;
                    --len;
                }
                ctx->buflen = (uint8_t)b;
                return;
            }
            while (b < 128u) {
                ctx->buf[b++] = *data++;
            }
            len -= (size_t)need;
            sha512_compress(ctx->state, ctx->buf);
            b = 0u;
        }
        while (len >= 128u) {
            sha512_compress(ctx->state, data);
            data += 128u;
            len -= 128u;
        }
        while (len > 0u) {
            ctx->buf[b++] = *data++;
            --len;
        }
        ctx->buflen = (uint8_t)b;
    }
#else
    while (len > 0) {
        ctx->buf[ctx->buflen++] = *data++;
        --len;
        if (ctx->buflen == 128u) {
            sha512_compress(ctx->state, ctx->buf);
            ctx->buflen = 0;
        }
    }
#endif
}

uECC_NOINLINE static void uECC_sha512_builtin_final(uECC_sha512_builtin_ctx *ctx, uint8_t out[64]) {
    uint8_t len_be[16];
#if !uECC_USE_X64_SHA512_OPT
    uint8_t pad = 0x80u;
#endif
    unsigned i;

    sha512_store_be64(len_be, ctx->total_bytes >> 61);
    sha512_store_be64(len_be + 8u, ctx->total_bytes << 3);

#if uECC_USE_X64_SHA512_OPT
    {
        unsigned b = ctx->buflen & 127u;
        ctx->buf[b++] = 0x80u;
        if (b > 112u) {
            while (b < 128u) { ctx->buf[b++] = 0u; uECC_LOOP_BARRIER(b); }
            sha512_compress(ctx->state, ctx->buf);
            b = 0u;
        }
        while (b < 112u) { ctx->buf[b++] = 0u; uECC_LOOP_BARRIER(b); }
        for (i = 0; i < 16u; ++i) { ctx->buf[112u + i] = len_be[i]; }
        sha512_compress(ctx->state, ctx->buf);
        ctx->buflen = 0u;
    }
#else
    uECC_sha512_builtin_update(ctx, &pad, 1u);
    pad = 0;
    while (ctx->buflen != 112u) {
        uECC_sha512_builtin_update(ctx, &pad, 1u);
    }
    uECC_sha512_builtin_update(ctx, len_be, 16u);
#endif

    for (i = 0; i < 8u; ++i) {
        sha512_store_be64(out + i * 8u, ctx->state[i]);
    }
}

#endif /* uECC_SHA_COMPACT */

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
/* Access the active typed union arm directly (uECC is the initial struct member),
   keeping the function-pointer thunks free of local variables (PIC18 XC8 v3.10). */
#if (uECC_SHA_COMPACT == 1)
#define uECC_SHA512_CTX_PTR(hc) \
    (&((uECC_SHA512_HashContext *)(void *)(uintptr_t)(hc))->state_buf.u8)
#elif (uECC_SHA_COMPACT == 2)
#define uECC_SHA512_CTX_PTR(hc) \
    (&((uECC_SHA512_HashContext *)(void *)(uintptr_t)(hc))->state_buf.u16)
#else
#define uECC_SHA512_CTX_PTR(hc) \
    (&((uECC_SHA512_HashContext *)(void *)(uintptr_t)(hc))->state_buf.u64)
#endif

static void uECC_sha512_hc_init(const uECC_HashContext *base) {
    uECC_sha512_builtin_init(uECC_SHA512_CTX_PTR(base));
}

static void uECC_sha512_hc_update(const uECC_HashContext *base,
                                  const uint8_t *message,
                                  unsigned message_size) {
    uECC_sha512_builtin_update(uECC_SHA512_CTX_PTR(base), message, (size_t)message_size);
}

static void uECC_sha512_hc_finish(const uECC_HashContext *base, uint8_t *hash_result) {
    uECC_sha512_builtin_final(uECC_SHA512_CTX_PTR(base), hash_result);
}

uECC_NOINLINE void uECC_SHA512_HashContext_init(uECC_SHA512_HashContext *ctx) {
    ctx->uECC.init_hash = &uECC_sha512_hc_init;
    ctx->uECC.update_hash = &uECC_sha512_hc_update;
    ctx->uECC.finish_hash = &uECC_sha512_hc_finish;
    ctx->uECC.block_size = uECC_SHA512_BLOCK_SIZE;
    ctx->uECC.result_size = uECC_SHA512_RESULT_SIZE;
    ctx->uECC.tmp = ctx->tmp; /* Self-pointer: struct must not be copied/moved after init. */
    uECC_sha512_builtin_init(uECC_SHA512_CTX_PTR(&ctx->uECC));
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
uECC_NOINLINE
int uECC_sign_recoverable_sha512(const uint8_t *private_key,
                                 const uint8_t *message,
                                 size_t message_size,
                                 uint8_t *signature,
                                 uint8_t *recovery_id,
                                 uECC_Curve curve) {
#else
uECC_NOINLINE
int uECC_sign_sha512(const uint8_t *private_key,
                     const uint8_t *message,
                     size_t message_size,
                     uint8_t *signature,
                     uECC_Curve curve) {
#endif
#if (uECC_PLATFORM == uECC_pic18)
    uECC_SHA512_HashContext *ctx = &uECC_pic18_sha_ctx.s512;
#else
    uECC_SHA512_HashContext ctx_buf;
    uECC_SHA512_HashContext *ctx = &ctx_buf;
#endif
    uECC_SHA512_HashContext_init(ctx);
    return uECC_sign_with_hc(private_key, message, message_size, &ctx->uECC, sizeof(*ctx),
                             signature, uECC_RECID_ARG(recovery_id) curve);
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

uECC_NOINLINE
int uECC_verify_sha512(const uint8_t *public_key,
                       const uint8_t *message,
                       size_t message_size,
                       const uint8_t *signature,
                       uECC_Curve curve) {
    uint8_t digest[uECC_SHA512_RESULT_SIZE];
    uECC_sha512_hash_message(message, message_size, digest);
    return uECC_verify(public_key, digest, uECC_SHA512_RESULT_SIZE, signature, curve);
}

#if uECC_SUPPORT_RECOVER_PUBKEY
uECC_NOINLINE
int uECC_recover_public_key_sha512(const uint8_t *message,
                                   size_t message_size,
                                   const uint8_t *signature,
                                   uint8_t recovery_id,
                                   uint8_t *public_key,
                                   uECC_Curve curve) {
    uint8_t digest[uECC_SHA512_RESULT_SIZE];
    uECC_sha512_hash_message(message, message_size, digest);
    return uECC_recover_public_key(digest, uECC_SHA512_RESULT_SIZE,
                                   signature, recovery_id, public_key, curve);
}

uECC_NOINLINE
int uECC_verify_recoverable_sha512(const uint8_t *public_key,
                                   const uint8_t *message,
                                   size_t message_size,
                                   const uint8_t *signature,
                                   uint8_t recovery_id,
                                   uECC_Curve curve) {
    uint8_t digest[uECC_SHA512_RESULT_SIZE];
    uECC_sha512_hash_message(message, message_size, digest);
    return uECC_verify_recoverable(public_key, digest, uECC_SHA512_RESULT_SIZE,
                                   signature, recovery_id, curve);
}
#endif
#endif /* uECC_HAS_ECDSA */
#undef uECC_SHA512_CTX_PTR
#endif /* uECC_SUPPORTS_SHA512 */

#endif /* _UECC_SHA512_H_ */
