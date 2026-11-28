/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Self-contained RFC 6979 deterministic ECDSA test vectors (SHA-256).
   Covers RFC 6979 Appendix A.2.3 (secp192r1), A.2.4 (secp224r1), A.2.5 (secp256r1),
   A.2.6 (secp384r1), plus secp256k1, secp160r1 (161-bit private key),
   brainpoolP256r1, brainpoolP384r1, and h1 >= n cases. */

#include "uECC.h"

#include <stdio.h>
#include <string.h>

/* ---- Minimal standalone SHA-256 (FIPS 180-4) ---- */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buf[64];
    unsigned buflen;
} TestSHA256;

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(TestSHA256 *ctx, const uint8_t block[64]) {
    uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
    unsigned i;
    for (i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
    }
    for (; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];
    for (i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        t1 = h + S1 + ch + SHA256_K[i] + w[i];
        t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(TestSHA256 *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

static void sha256_update(TestSHA256 *ctx, const uint8_t *data, unsigned len) {
    unsigned i;
    for (i = 0; i < len; ++i) {
        ctx->buf[ctx->buflen++] = data[i];
        if (ctx->buflen == 64) {
            sha256_transform(ctx, ctx->buf);
            ctx->bitlen += 512;
            ctx->buflen = 0;
        }
    }
}

static void sha256_final(TestSHA256 *ctx, uint8_t out[32]) {
    unsigned i;
    ctx->bitlen += (uint64_t)ctx->buflen * 8u;
    ctx->buf[ctx->buflen++] = 0x80u;
    if (ctx->buflen > 56) {
        while (ctx->buflen < 64) ctx->buf[ctx->buflen++] = 0;
        sha256_transform(ctx, ctx->buf);
        ctx->buflen = 0;
    }
    while (ctx->buflen < 56) ctx->buf[ctx->buflen++] = 0;
    for (i = 0; i < 8; ++i) {
        ctx->buf[56 + i] = (uint8_t)(ctx->bitlen >> (56u - 8u * i));
    }
    sha256_transform(ctx, ctx->buf);
    for (i = 0; i < 8; ++i) {
        out[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

typedef struct {
    uECC_HashContext uECC;
    TestSHA256 ctx;
} SHA256_HashContext;

static void init_SHA256(const uECC_HashContext *base) {
    SHA256_HashContext *context = (SHA256_HashContext *)base;
    sha256_init(&context->ctx);
}

static void update_SHA256(const uECC_HashContext *base,
                          const uint8_t *message,
                          unsigned message_size) {
    SHA256_HashContext *context = (SHA256_HashContext *)base;
    sha256_update(&context->ctx, message, message_size);
}

static void finish_SHA256(const uECC_HashContext *base, uint8_t *hash_result) {
    SHA256_HashContext *context = (SHA256_HashContext *)base;
    sha256_final(&context->ctx, hash_result);
}

static int hex_to_bytes(const char *hex, uint8_t *out, unsigned count) {
    unsigned i;
    for (i = 0; i < count; ++i) {
        unsigned v = 0;
        unsigned j;
        for (j = 0; j < 2; ++j) {
            char c = hex[i * 2 + j];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
            else return 0;
        }
        out[i] = (uint8_t)v;
    }
    return 1;
}

typedef struct {
    const char *name;
    const char *priv_hex;
    const char *hash_hex;
    unsigned hash_len;
    const char *r_hex;
    const char *s_hex;
} RFC6979Vector;

static int run_vector(const RFC6979Vector *vec, uECC_Curve curve, const uECC_HashContext *hctx) {
    uint8_t priv_be[48] = {0}, hash_be[48] = {0}, exp_r[48] = {0}, exp_s[48] = {0};
    uint8_t priv[48] = {0}, hash[48] = {0}, pub[96] = {0}, sig[96] = {0};
    unsigned priv_sz = (unsigned)uECC_curve_private_key_size(curve);
    unsigned nbytes = (unsigned)uECC_curve_public_key_size(curve) / 2u;
    unsigned i;

    if (!hex_to_bytes(vec->priv_hex, priv_be, priv_sz) ||
        !hex_to_bytes(vec->hash_hex, hash_be, vec->hash_len) ||
        !hex_to_bytes(vec->r_hex, exp_r, nbytes) ||
        !hex_to_bytes(vec->s_hex, exp_s, nbytes)) {
        printf("FAIL %s: bad hex vector\n", vec->name);
        return 0;
    }

#if uECC_VLI_NATIVE_LITTLE_ENDIAN
    if (vec->hash_len != priv_sz || priv_sz != nbytes) {
        return 1;
    }
    for (i = 0; i < priv_sz; ++i) priv[i] = priv_be[priv_sz - 1u - i];
    for (i = 0; i < vec->hash_len; ++i) hash[i] = hash_be[vec->hash_len - 1u - i];
#else
    (void)i;
    memcpy(priv, priv_be, priv_sz);
    memcpy(hash, hash_be, vec->hash_len);
#endif

    if (!uECC_sign_deterministic(priv, hash, vec->hash_len, hctx, sig, curve)) {
        printf("FAIL %s: uECC_sign_deterministic returned 0\n", vec->name);
        return 0;
    }
    if (!uECC_compute_public_key(priv, pub, curve) ||
        !uECC_verify(pub, hash, vec->hash_len, sig, curve)) {
        printf("FAIL %s: signature did not verify\n", vec->name);
        return 0;
    }

#if uECC_RFC6979_CONFORMANT
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
    for (i = 0; i < nbytes; ++i) {
        if (sig[i] != exp_r[nbytes - 1u - i] || sig[nbytes + i] != exp_s[nbytes - 1u - i]) {
            printf("FAIL %s: LE signature mismatch\n", vec->name);
            return 0;
        }
    }
#else
    if (memcmp(sig, exp_r, nbytes) != 0 || memcmp(sig + nbytes, exp_s, nbytes) != 0) {
        printf("FAIL %s: signature mismatch\n", vec->name);
        return 0;
    }
#endif
#endif /* uECC_RFC6979_CONFORMANT */
    return 1;
}

int main(void) {
    /* SHA-256("sample") and SHA-256("test") */
    const char *H_SAMPLE = "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf";
    const char *H_TEST   = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    const char *H_ALLFF  = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    uint8_t tmp[32 + 32 + 64];
    SHA256_HashContext hctx;
    int ok = 1;

    hctx.uECC.init_hash = &init_SHA256;
    hctx.uECC.update_hash = &update_SHA256;
    hctx.uECC.finish_hash = &finish_SHA256;
    hctx.uECC.block_size = 64;
    hctx.uECC.result_size = 32;
    hctx.uECC.tmp = tmp;

#if uECC_SUPPORTS_secp192r1
    {
        /* RFC 6979 Appendix A.2.3 (P-192, SHA-256, "sample") */
        const RFC6979Vector v = {
            "P-192 SHA-256 sample",
            "6fab034934e4c0fc9ae67f5b5659a9d7d1fefd187ee09fd4",
            H_SAMPLE, 32,
            "4b0b8ce98a92866a2820e20aa6b75b56382e0f9bfd5ecb55",
            "ccdb006926ea9565cbadc840829d8c384e06de1f1e381b85"
        };
        ok &= run_vector(&v, uECC_secp192r1(), &hctx.uECC);
    }
#endif

#if uECC_SUPPORTS_secp224r1
    {
        /* RFC 6979 Appendix A.2.4 (P-224, SHA-256, "sample") */
        const RFC6979Vector v = {
            "P-224 SHA-256 sample",
            "f220266e1105bfe3083e03ec7a3a654651f45e37167e88600bf257c1",
            H_SAMPLE, 32,
            "61aa3da010e8e8406c656bc477a7a7189895e7e840cdfe8ff42307ba",
            "bc814050dab5d23770879494f9e0a680dc1af7161991bde692b10101"
        };
        ok &= run_vector(&v, uECC_secp224r1(), &hctx.uECC);
    }
#endif

#if uECC_SUPPORTS_secp256r1
    {
        /* RFC 6979 Appendix A.2.5 (P-256, SHA-256, "sample" and "test", plus h1 >= n) */
        const RFC6979Vector v1 = {
            "P-256 SHA-256 sample",
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
            H_SAMPLE, 32,
            "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
            "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
        };
        const RFC6979Vector v2 = {
            "P-256 SHA-256 test",
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
            H_TEST, 32,
            "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
            "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"
        };
        const RFC6979Vector v3 = {
            "P-256 SHA-256 h>=n",
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
            H_ALLFF, 32,
            "1f2adbc54b88764c279f689fc9505959fc9e73e80dc20889a4e0be91865de75b",
            "9d109b65e2fbfc0ae42ba0b2e5f03670cd458cff4882df6783f3d93d607d1755"
        };
        ok &= run_vector(&v1, uECC_secp256r1(), &hctx.uECC);
        ok &= run_vector(&v2, uECC_secp256r1(), &hctx.uECC);
        ok &= run_vector(&v3, uECC_secp256r1(), &hctx.uECC);
    }
#endif

#if uECC_SUPPORTS_secp256k1
    {
        const RFC6979Vector v = {
            "secp256k1 SHA-256 sample",
            "ebb2c082fd7727890a28ac82f6bdf97bad8de9f5d7c9028692de1a255cad3e0f",
            H_SAMPLE, 32,
            "663656c743dd96ddcffe7ef30188086a24e876e821fa1126ac3038b564baa65b",
            "324d523cb5718d05c24c06f06608f3850f0117cdc2bf61f36a91110f5bbcfe2b"
        };
        ok &= run_vector(&v, uECC_secp256k1(), &hctx.uECC);
    }
#endif

#if uECC_SUPPORTS_secp160r1
    {
        /* 161-bit private key (21 bytes with leading 0x01) */
        const RFC6979Vector v = {
            "secp160r1 161-bit key SHA-256 sample",
            "010000000000000000000000000000000000000123",
            H_SAMPLE, 32,
            "b277b5b074bb8aee80bef813eaec7680366a310b",
            "38eac1686bc8926d8e5f44a2a6d060c35b6dadb4"
        };
        ok &= run_vector(&v, uECC_secp160r1(), &hctx.uECC);
    }
#endif

#if uECC_SUPPORTS_secp384r1
    {
        /* RFC 6979 Appendix A.2.6 (P-384, SHA-256, "sample" and "test") */
        const RFC6979Vector v1 = {
            "P-384 SHA-256 sample",
            "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
            H_SAMPLE, 32,
            "21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33bde1e888e63355d92fa2b3c36d8fb2cd",
            "f3aa443fb107745bf4bd77cb3891674632068a10ca67e3d45db2266fa7d1feebefdc63eccd1ac42ec0cb8668a4fa0ab0"
        };
        const RFC6979Vector v2 = {
            "P-384 SHA-256 test",
            "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
            H_TEST, 32,
            "6d6defac9ab64dabafe36c6bf510352a4cc27001263638e5b16d9bb51d451559f918eedaf2293be5b475cc8f0188636b",
            "2d46f3becbcc523d5f1a1256bf0c9b024d879ba9e838144c8ba6baeb4b53b47d51ab373f9845c0514eefb14024787265"
        };
        ok &= run_vector(&v1, uECC_secp384r1(), &hctx.uECC);
        ok &= run_vector(&v2, uECC_secp384r1(), &hctx.uECC);
    }
#endif

#if uECC_SUPPORTS_brainpoolP256r1
    {
        /* brainpoolP256r1, SHA-256, RFC 7027 A.1 dA, "sample", "test", and h1 >= n */
        const RFC6979Vector v1 = {
            "brainpoolP256r1 SHA-256 sample",
            "81db1ee100150ff2ea338d708271be38300cb54241d79950f77b063039804f1d",
            H_SAMPLE, 32,
            "8a6b3a1a10a8ce1459cdeed0cb1884597642e6bc47b9c552ea6114a0d03c40dd",
            "466c80b901174c93369e5736a6993c081087040f5c7039f314e02a2853d6f87f"
        };
        const RFC6979Vector v2 = {
            "brainpoolP256r1 SHA-256 test",
            "81db1ee100150ff2ea338d708271be38300cb54241d79950f77b063039804f1d",
            H_TEST, 32,
            "0de1d68858c26865160b58ed0f7f99036f5e8050d190fd50c136cb5c6d097e86",
            "58731440546ce6b60664bc9540cab916a75874bd013bde4f2a1d684bc7a54f51"
        };
        const RFC6979Vector v3 = {
            "brainpoolP256r1 SHA-256 h>=n",
            "81db1ee100150ff2ea338d708271be38300cb54241d79950f77b063039804f1d",
            H_ALLFF, 32,
            "334b91f8ce111d30700432f022d0eb2d5ba4bd014a1cfafd221e105fcbb0f4c0",
            "3b34ad99e24930b9e6ce81da1a0b5c630a6fd5188aa09dcae51f3f3b1770748f"
        };
        ok &= run_vector(&v1, uECC_brainpoolP256r1(), &hctx.uECC);
        ok &= run_vector(&v2, uECC_brainpoolP256r1(), &hctx.uECC);
        ok &= run_vector(&v3, uECC_brainpoolP256r1(), &hctx.uECC);
    }
#endif

#if uECC_SUPPORTS_brainpoolP384r1
    {
        /* brainpoolP384r1, SHA-256, RFC 7027 A.2 dA, "sample" and "test" */
        const RFC6979Vector v1 = {
            "brainpoolP384r1 SHA-256 sample",
            "1e20f5e048a5886f1f157c74e91bde2b98c8b52d58e5003d57053fc4b0bd65d6f15eb5d1ee1610df870795143627d042",
            H_SAMPLE, 32,
            "5637d4eb3825df7c7eec18f4a86ad6d147679b09517752b84ae78596fb3307018776efba68443b742898dabcdee12a46",
            "6034a6858ef0544a0a34cb40a1975fe95d56f7e2ca57eb0913cbaaf3c37892b0728bb00fca7aa4ed44e91a546017e435"
        };
        const RFC6979Vector v2 = {
            "brainpoolP384r1 SHA-256 test",
            "1e20f5e048a5886f1f157c74e91bde2b98c8b52d58e5003d57053fc4b0bd65d6f15eb5d1ee1610df870795143627d042",
            H_TEST, 32,
            "520fe24cc44d21283de18dd3a1b1834e8a2a31fa5d7ebce114999546437f297b30abd2d69a351d15c5c542ddae13bf4a",
            "412cd4cb73605dd757ac6ab5b3f8d33341ac02c8205e0436c80538b19f1b91b51b846191b108f5ec6d6aa1265e6e3851"
        };
        ok &= run_vector(&v1, uECC_brainpoolP384r1(), &hctx.uECC);
        ok &= run_vector(&v2, uECC_brainpoolP384r1(), &hctx.uECC);
    }
#endif

    if (ok) {
        printf("All RFC 6979 tests passed\n");
        return 0;
    }
    return 1;
}
