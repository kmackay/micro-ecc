/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Tests for opt-in uECC_SUPPORT_RECOVER_PUBKEY (uECC_sign_recoverable,
   uECC_sign_deterministic_recoverable, uECC_recover_public_key) and
   uECC_SUPPORT_NORMALIZE_SIGNATURE (uECC_normalize_signature). */

#include "uECC.h"

#include <stdio.h>
#include <string.h>

#if uECC_SUPPORT_RECOVER_PUBKEY || uECC_SUPPORT_NORMALIZE_SIGNATURE

/* ---- Minimal standalone SHA-256 for deterministic signing tests ---- */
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
    sha256_init(&((SHA256_HashContext *)base)->ctx);
}

static void update_SHA256(const uECC_HashContext *base,
                          const uint8_t *message,
                          unsigned message_size) {
    sha256_update(&((SHA256_HashContext *)base)->ctx, message, message_size);
}

static void finish_SHA256(const uECC_HashContext *base, uint8_t *hash_result) {
    sha256_final(&((SHA256_HashContext *)base)->ctx, hash_result);
}

static int test_curve(const char *name, uECC_Curve curve, const uECC_HashContext *hctx) {
    uint64_t priv_buf[6] = {0};
    uint64_t pub_buf[12] = {0};
    uint64_t hash_buf[6] = {0};
    uint64_t sig_buf[12] = {0};
    uint64_t sig2_buf[12] = {0};
    uint8_t *priv = (uint8_t *)priv_buf;
    uint8_t *pub = (uint8_t *)pub_buf;
    uint8_t *hash = (uint8_t *)hash_buf;
    uint8_t *sig = (uint8_t *)sig_buf;
    uint8_t *sig2 = (uint8_t *)sig2_buf;
#if uECC_SUPPORT_RECOVER_PUBKEY
    uint64_t rec_buf[12] = {0};
    uint8_t *rec = (uint8_t *)rec_buf;
    int saw_even = 0, saw_odd = 0;
#endif
    unsigned pub_sz = (unsigned)uECC_curve_public_key_size(curve);
    unsigned sig_sz = pub_sz;
    unsigned comp_sz = pub_sz / 2u;
    int i;
#if uECC_SUPPORT_NORMALIZE_SIGNATURE
    int saw_norm_changed = 0, saw_norm_unchanged = 0;
#endif

    for (i = 0; i < 32; ++i) {
#if uECC_SUPPORT_RECOVER_PUBKEY
        uint8_t recid = 0xFFu;
        uint8_t recid_det = 0xFFu;
#endif

        if (!uECC_make_key(pub, priv, curve)) {
            printf("FAIL %s: make_key\n", name);
            return 0;
        }
        if (i == 0) {
            /* Exercise zero message hash (u1 == 0 in recovery). */
            memset(hash, 0, comp_sz);
        } else {
            memcpy(hash, pub, comp_sz);
            hash[0] ^= (uint8_t)i;
        }

#if uECC_SUPPORT_RECOVER_PUBKEY
        /* 1. Random recoverable signing */
        if (!uECC_sign_recoverable(priv, hash, comp_sz, sig, &recid, curve)) {
            printf("FAIL %s: sign_recoverable\n", name);
            return 0;
        }
        if (recid > 3) {
            printf("FAIL %s: recid out of range (%u)\n", name, (unsigned)recid);
            return 0;
        }
        if (recid & 1) saw_odd = 1; else saw_even = 1;
        if (!uECC_verify(pub, hash, comp_sz, sig, curve)) {
            printf("FAIL %s: verify random recoverable sig\n", name);
            return 0;
        }
        /* NULL recovery_id must work cleanly */
        if (!uECC_sign_recoverable(priv, hash, comp_sz, sig2, 0, curve) ||
                !uECC_verify(pub, hash, comp_sz, sig2, curve)) {
            printf("FAIL %s: sign_recoverable(NULL)\n", name);
            return 0;
        }

        memset(rec, 0, sizeof(rec_buf));
        if (!uECC_recover_public_key(hash, comp_sz, sig, recid, rec, curve)) {
            printf("FAIL %s: recover_public_key (random, i=%d)\n", name, i);
            return 0;
        }
        if (memcmp(rec, pub, pub_sz) != 0) {
            printf("FAIL %s: recovered key mismatch (random, i=%d)\n", name, i);
            return 0;
        }
        /* Flipping y-parity must recover a different point (not equal to pub) */
        if (uECC_recover_public_key(hash, comp_sz, sig, (uint8_t)(recid ^ 1u), rec, curve) &&
                memcmp(rec, pub, pub_sz) == 0) {
            printf("FAIL %s: wrong recid unexpectedly recovered same pubkey\n", name);
            return 0;
        }

        /* 2. Deterministic recoverable signing must match uECC_sign_deterministic */
        if (!uECC_sign_deterministic_recoverable(priv, hash, comp_sz, hctx, sig, &recid_det, curve) ||
                !uECC_sign_deterministic(priv, hash, comp_sz, hctx, sig2, curve)) {
            printf("FAIL %s: sign_deterministic_recoverable\n", name);
            return 0;
        }
        if (memcmp(sig, sig2, sig_sz) != 0 || recid_det > 3) {
            printf("FAIL %s: deterministic recoverable sig != deterministic sig\n", name);
            return 0;
        }
        if (!uECC_verify(pub, hash, comp_sz, sig, curve)) {
            printf("FAIL %s: verify deterministic recoverable sig\n", name);
            return 0;
        }

        memset(rec, 0, sizeof(rec_buf));
        if (!uECC_recover_public_key(hash, comp_sz, sig, recid_det, rec, curve) ||
                memcmp(rec, pub, pub_sz) != 0) {
            printf("FAIL %s: recover_public_key (deterministic, i=%d)\n", name, i);
            return 0;
        }
#else
        /* Normalize-only build: sign with standard APIs */
        if (!uECC_sign(priv, hash, comp_sz, sig2, curve) ||
                !uECC_verify(pub, hash, comp_sz, sig2, curve) ||
                !uECC_normalize_signature(sig2, 0, curve) ||
                !uECC_verify(pub, hash, comp_sz, sig2, curve)) {
            printf("FAIL %s: sign + normalize(NULL)\n", name);
            return 0;
        }
        if (!uECC_sign_deterministic(priv, hash, comp_sz, hctx, sig, curve) ||
                !uECC_verify(pub, hash, comp_sz, sig, curve)) {
            printf("FAIL %s: sign_deterministic\n", name);
            return 0;
        }
#endif

#if uECC_SUPPORT_NORMALIZE_SIGNATURE
        {
#if uECC_SUPPORT_RECOVER_PUBKEY
            uint8_t recid_in = recid_det;
#else
            uint8_t recid_in = (uint8_t)(i & 3u);
#endif
            uint8_t recid_norm = recid_in;
            memcpy(sig2, sig, sig_sz);
            if (!uECC_normalize_signature(sig2, &recid_norm, curve)) {
                printf("FAIL %s: normalize_signature returned 0\n", name);
                return 0;
            }
            if (memcmp(sig2, sig, sig_sz) != 0) {
                saw_norm_changed = 1;
                if (recid_norm != (uint8_t)(recid_in ^ 1u)) {
                    printf("FAIL %s: normalize did not flip recid bit 0\n", name);
                    return 0;
                }
            } else {
                saw_norm_unchanged = 1;
                if (recid_norm != recid_in) {
                    printf("FAIL %s: normalize flipped recid when s unchanged\n", name);
                    return 0;
                }
            }
            if (!uECC_verify(pub, hash, comp_sz, sig2, curve)) {
                printf("FAIL %s: verify after normalize\n", name);
                return 0;
            }
            /* Idempotent on already-normalized signature, and works with NULL recovery_id */
            {
                uint8_t recid_again = recid_norm;
                uint64_t sig3_buf[12] = {0};
                uint8_t *sig3 = (uint8_t *)sig3_buf;
                memcpy(sig3, sig2, sig_sz);
                if (!uECC_normalize_signature(sig3, &recid_again, curve) ||
                        memcmp(sig3, sig2, sig_sz) != 0 || recid_again != recid_norm) {
                    printf("FAIL %s: normalize not idempotent\n", name);
                    return 0;
                }
                if (!uECC_normalize_signature(sig3, 0, curve) ||
                        memcmp(sig3, sig2, sig_sz) != 0) {
                    printf("FAIL %s: normalize(NULL) failed\n", name);
                    return 0;
                }
            }
#if uECC_SUPPORT_RECOVER_PUBKEY
            memset(rec, 0, sizeof(rec_buf));
            if (!uECC_recover_public_key(hash, comp_sz, sig2, recid_norm, rec, curve) ||
                    memcmp(rec, pub, pub_sz) != 0) {
                printf("FAIL %s: recover after normalize mismatch (i=%d)\n", name, i);
                return 0;
            }
#endif
        }
#endif
    }

#if uECC_SUPPORT_RECOVER_PUBKEY
    if (!saw_even || !saw_odd) {
        printf("FAIL %s: expected both even and odd recovery_id parities\n", name);
        return 0;
    }
#endif
#if uECC_SUPPORT_NORMALIZE_SIGNATURE
    if (!saw_norm_changed || !saw_norm_unchanged) {
        printf("FAIL %s: expected both high-S and low-S signatures\n", name);
        return 0;
    }
    /* Invalid signatures rejected by uECC_normalize_signature */
    memset(sig, 0, sig_sz);
    if (uECC_normalize_signature(sig, 0, curve)) {
        printf("FAIL %s: normalize accepted zero sig\n", name);
        return 0;
    }
    /* Zero r with nonzero s, and nonzero r with zero s must be rejected */
    memset(sig, 0, sig_sz);
    sig[comp_sz] = 1;
    if (uECC_normalize_signature(sig, 0, curve)) {
        printf("FAIL %s: normalize accepted r=0\n", name);
        return 0;
    }
    memset(sig, 0, sig_sz);
    sig[0] = 1;
    if (uECC_normalize_signature(sig, 0, curve)) {
        printf("FAIL %s: normalize accepted s=0\n", name);
        return 0;
    }
    /* All-FF is >= n on every curve except secp160r1 (where n > 2^160 > 0xFF..FF). */
    if (uECC_curve_private_key_size(curve) == (int)comp_sz) {
        memset(sig, 0xFF, sig_sz);
        if (uECC_normalize_signature(sig, 0, curve)) {
            printf("FAIL %s: normalize accepted all-FF sig\n", name);
            return 0;
        }
    }
#endif

#if uECC_SUPPORT_RECOVER_PUBKEY
    /* Negative recovery checks: invalid recid, zero r/s, r/s >= n, non-residue x */
    if (uECC_recover_public_key(hash, comp_sz, sig, 4, rec, curve)) {
        printf("FAIL %s: recover accepted recid=4\n", name);
        return 0;
    }
    memset(sig2, 0, sig_sz);
    if (uECC_recover_public_key(hash, comp_sz, sig2, 0, rec, curve)) {
        printf("FAIL %s: recover accepted zero sig\n", name);
        return 0;
    }
    memset(sig2, 0xFF, sig_sz);
    if (uECC_recover_public_key(hash, comp_sz, sig2, 0, rec, curve)) {
        printf("FAIL %s: recover accepted r,s >= n\n", name);
        return 0;
    }
    /* Probe small r = 1..64 so we hit both quadratic residues and non-residues (incl. secp224r1). */
    {
        int saw_nonres = 0;
        unsigned rx_try;
        memset(sig2, 0, sig_sz);
        /* Set s = 1 */
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
        sig2[comp_sz] = 1;
#else
        sig2[sig_sz - 1] = 1;
#endif
        for (rx_try = 1; rx_try <= 64; ++rx_try) {
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
            sig2[0] = (uint8_t)rx_try;
#else
            sig2[comp_sz - 1] = (uint8_t)rx_try;
#endif
            if (uECC_recover_public_key(hash, comp_sz, sig2, 0, rec, curve)) {
                if (!uECC_valid_public_key(rec, curve) ||
                        !uECC_verify(rec, hash, comp_sz, sig2, curve)) {
                    printf("FAIL %s: recovered key for r=%u did not verify\n", name, rx_try);
                    return 0;
                }
            } else {
                saw_nonres = 1;
            }
        }
        if (!saw_nonres) {
            printf("FAIL %s: expected at least one non-residue r in 1..64\n", name);
            return 0;
        }
        /* Overflow recid=2/3 test: for curves with p > n (num_n_bits <= num_bytes * 8),
           probe r = 1..64 with recid = 2 and 3 (x_R = r + n < p). On secp160r1 (n > p),
           recid = 2/3 must always fail. */
        if (uECC_curve_private_key_size(curve) > (int)comp_sz) {
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
            sig2[0] = 1;
#else
            sig2[comp_sz - 1] = 1;
#endif
            if (uECC_recover_public_key(hash, comp_sz, sig2, 2, rec, curve) ||
                    uECC_recover_public_key(hash, comp_sz, sig2, 3, rec, curve)) {
                printf("FAIL %s: secp160r1 accepted recid >= 2\n", name);
                return 0;
            }
        } else {
            int saw_ovf_ok = 0;
            for (rx_try = 1; rx_try <= 64 && !saw_ovf_ok; ++rx_try) {
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
                sig2[0] = (uint8_t)rx_try;
#else
                sig2[comp_sz - 1] = (uint8_t)rx_try;
#endif
                if (uECC_recover_public_key(hash, comp_sz, sig2, 2, rec, curve)) {
                    uint64_t rec3_buf[12] = {0};
                    uint8_t *rec3 = (uint8_t *)rec3_buf;
                    if (!uECC_valid_public_key(rec, curve) ||
                            !uECC_verify(rec, hash, comp_sz, sig2, curve)) {
                        printf("FAIL %s: recid=2 recovered key did not verify\n", name);
                        return 0;
                    }
                    if (!uECC_recover_public_key(hash, comp_sz, sig2, 3, rec3, curve) ||
                            !uECC_valid_public_key(rec3, curve) ||
                            !uECC_verify(rec3, hash, comp_sz, sig2, curve) ||
                            memcmp(rec, rec3, pub_sz) == 0) {
                        printf("FAIL %s: recid=3 recovered key check failed\n", name);
                        return 0;
                    }
                    saw_ovf_ok = 1;
                }
            }
            if (!saw_ovf_ok) {
                printf("FAIL %s: expected an on-curve x_R = n + r in 1..64\n", name);
                return 0;
            }
        }
    }
#endif

    printf("  %s: passed\n", name);
    return 1;
}

#endif /* uECC_SUPPORT_RECOVER_PUBKEY || uECC_SUPPORT_NORMALIZE_SIGNATURE */

int main(void) {
#if !uECC_SUPPORT_RECOVER_PUBKEY && !uECC_SUPPORT_NORMALIZE_SIGNATURE
    printf("Skipping test_recovery (uECC_SUPPORT_RECOVER_PUBKEY=0 and uECC_SUPPORT_NORMALIZE_SIGNATURE=0)\n");
    return 0;
#else
    uint8_t tmp[32 + 32 + 64];
    SHA256_HashContext hctx;
    int ok = 1;

    hctx.uECC.init_hash = &init_SHA256;
    hctx.uECC.update_hash = &update_SHA256;
    hctx.uECC.finish_hash = &finish_SHA256;
    hctx.uECC.block_size = 64;
    hctx.uECC.result_size = 32;
    hctx.uECC.tmp = tmp;

    printf("Testing ECDSA"
#if uECC_SUPPORT_RECOVER_PUBKEY
           " recover_public_key"
#endif
#if uECC_SUPPORT_NORMALIZE_SIGNATURE
           " normalize_signature"
#endif
           ":\n");

#if uECC_SUPPORTS_secp160r1
    ok &= test_curve("secp160r1", uECC_secp160r1(), &hctx.uECC);
#endif
#if uECC_SUPPORTS_secp192r1
    ok &= test_curve("secp192r1", uECC_secp192r1(), &hctx.uECC);
#endif
#if uECC_SUPPORTS_secp224r1
    ok &= test_curve("secp224r1", uECC_secp224r1(), &hctx.uECC);
#endif
#if uECC_SUPPORTS_secp256r1
    ok &= test_curve("secp256r1", uECC_secp256r1(), &hctx.uECC);
#endif
#if uECC_SUPPORTS_secp256k1
    ok &= test_curve("secp256k1", uECC_secp256k1(), &hctx.uECC);
#endif
#if uECC_SUPPORTS_secp384r1
    ok &= test_curve("secp384r1", uECC_secp384r1(), &hctx.uECC);
#endif
#if uECC_SUPPORTS_brainpoolP256r1
    ok &= test_curve("brainpoolP256r1", uECC_brainpoolP256r1(), &hctx.uECC);
#endif
#if uECC_SUPPORTS_brainpoolP384r1
    ok &= test_curve("brainpoolP384r1", uECC_brainpoolP384r1(), &hctx.uECC);
#endif

    return ok ? 0 : 1;
#endif
}
