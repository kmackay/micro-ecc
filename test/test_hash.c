/* Copyright 2026, Kenneth MacKay. Licensed under the BSD 2-clause license. */

/* Unit tests for built-in uECC_SHA256_HashContext / uECC_SHA512_HashContext
   adapters and uECC_sign_sha* / uECC_verify_sha* (and recoverable/recovery)
   raw-message ECDSA helpers: NIST FIPS 180-4 / RFC 6234 test vectors,
   block-boundary streaming, context reuse, RFC 6979 vectors (BE and LE),
   and multi-curve round-trip tests. */

#include "uECC.h"

#include <stdio.h>
#include <string.h>

#if uECC_SUPPORTS_SHA256 || uECC_SUPPORTS_SHA512
static int hex_to_bytes(const char *hex, uint8_t *out, unsigned count) {
    unsigned i, j;
    for (i = 0; i < count; ++i) {
        unsigned v = 0;
        for (j = 0; j < 2u; ++j) {
            char c = hex[i * 2u + j];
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

static int check_hash_vec(const char *name,
                          const uECC_HashContext *hc,
                          const uint8_t *msg,
                          unsigned msg_len,
                          const char *expected_hex) {
    uint8_t expected[64];
    uint8_t digest[64];
    uint8_t digest_stream[64];
    unsigned i;

    if (!hex_to_bytes(expected_hex, expected, hc->result_size)) {
        printf("FAIL %s: bad expected hex\n", name);
        return 0;
    }

    /* One-shot */
    hc->init_hash(hc);
    hc->update_hash(hc, msg, msg_len);
    hc->finish_hash(hc, digest);
    if (memcmp(digest, expected, hc->result_size) != 0) {
        printf("FAIL %s: one-shot digest mismatch\n", name);
        return 0;
    }

    /* Byte-by-byte streaming + zero-length updates + context reuse */
    hc->init_hash(hc);
    hc->update_hash(hc, (const uint8_t *)0, 0);
    for (i = 0; i < msg_len; ++i) {
        hc->update_hash(hc, msg + i, 1u);
    }
    hc->update_hash(hc, (const uint8_t *)0, 0);
    hc->finish_hash(hc, digest_stream);
    if (memcmp(digest_stream, expected, hc->result_size) != 0) {
        printf("FAIL %s: streaming digest mismatch\n", name);
        return 0;
    }
    return 1;
}

static int check_edge_lengths(const char *label,
                              const uECC_HashContext *hc,
                              const unsigned *lengths,
                              unsigned num_lengths) {
    static const unsigned chunks[] = { 1u, 7u, 17u, 63u, 64u, 65u, 127u, 128u };
    uint8_t buf[260];
    uint8_t ref[64], got[64];
    unsigned i, li, ci;

    for (i = 0; i < sizeof(buf); ++i) {
        buf[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);
    }
    for (li = 0; li < num_lengths; ++li) {
        unsigned len = lengths[li];
        hc->init_hash(hc);
        hc->update_hash(hc, buf, len);
        hc->finish_hash(hc, ref);

        for (ci = 0; ci < sizeof(chunks) / sizeof(chunks[0]); ++ci) {
            unsigned pos = 0;
            unsigned step = chunks[ci];
            hc->init_hash(hc);
            while (pos < len) {
                unsigned n = (len - pos < step) ? (len - pos) : step;
                hc->update_hash(hc, buf + pos, n);
                pos += n;
            }
            hc->finish_hash(hc, got);
            if (memcmp(ref, got, hc->result_size) != 0) {
                printf("FAIL %s: edge len=%u chunk=%u mismatch\n", label, len, step);
                return 0;
            }
        }
    }
    return 1;
}

#if uECC_SUPPORTS_ECDSA && \
    (uECC_SUPPORTS_secp160r1 || uECC_SUPPORTS_secp192r1 || uECC_SUPPORTS_secp224r1 || \
     uECC_SUPPORTS_secp256r1 || uECC_SUPPORTS_secp256k1 || uECC_SUPPORTS_secp384r1 || \
     uECC_SUPPORTS_brainpoolP256r1 || uECC_SUPPORTS_brainpoolP384r1)
#define TEST_HASH_HAS_WEIERSTRASS_ECDSA 1
#else
#define TEST_HASH_HAS_WEIERSTRASS_ECDSA 0
#endif

#if TEST_HASH_HAS_WEIERSTRASS_ECDSA
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
static void reverse_bytes(uint8_t *buf, unsigned n) {
    unsigned i;
    for (i = 0; i < n / 2u; ++i) {
        uint8_t t = buf[i];
        buf[i] = buf[n - 1u - i];
        buf[n - 1u - i] = t;
    }
}
#endif

static int check_curve_wrappers(const char *name, uECC_Curve curve) {
    static const uint8_t msg[] = "The quick brown fox jumps over the lazy dog";
    static const uint8_t msg_tampered[] = "The quick brown fox jumps over the lazy dof";
    uint64_t priv_w[6], pub_w[12], sig_w[12], sig2_w[12];
    uint8_t *priv = (uint8_t *)priv_w;
    uint8_t *pub = (uint8_t *)pub_w;
    uint8_t *sig = (uint8_t *)sig_w;
    uint8_t *sig2 = (uint8_t *)sig2_w;
    unsigned priv_sz = (unsigned)uECC_curve_private_key_size(curve);
    unsigned pub_sz = (unsigned)uECC_curve_public_key_size(curve);
    unsigned sig_sz = pub_sz;
    unsigned i;

    /* Deterministic nonzero private key well below every curve's order n. */
    memset(priv, 0, sizeof(priv_w));
    for (i = 0; i < priv_sz; ++i) {
        priv[i] = (uint8_t)(0x11u + i);
    }
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
    priv[priv_sz - 1u] = 0x00u;
    if (priv_sz > 1u) {
        priv[priv_sz - 2u] = 0x01u;
    }
#else
    priv[0] = 0x00u;
    if (priv_sz > 1u) {
        priv[1] = 0x01u;
    }
#endif
    if (!uECC_compute_public_key(priv, pub, curve)) {
        printf("FAIL %s: compute_public_key\n", name);
        return 0;
    }

#if uECC_SUPPORTS_SHA256
    {
        uECC_SHA256_HashContext hc;
        uint8_t dig[32];
        unsigned take = (priv_sz < 32u) ? priv_sz : 32u;

        if (!uECC_sign_sha256(priv, msg, sizeof(msg) - 1u, sig, curve) ||
            !uECC_verify_sha256(pub, msg, sizeof(msg) - 1u, sig, curve)) {
            printf("FAIL %s: uECC_sign/verify_sha256\n", name);
            return 0;
        }
        if (uECC_verify_sha256(pub, msg_tampered, sizeof(msg_tampered) - 1u, sig, curve)) {
            printf("FAIL %s: uECC_verify_sha256 accepted tampered msg\n", name);
            return 0;
        }
        sig[0] ^= 0x01u;
        if (uECC_verify_sha256(pub, msg, sizeof(msg) - 1u, sig, curve)) {
            printf("FAIL %s: uECC_verify_sha256 accepted tampered sig\n", name);
            return 0;
        }
        sig[0] ^= 0x01u;

        /* Must match manual hash + uECC_sign_deterministic(). */
        uECC_SHA256_HashContext_init(&hc);
        hc.uECC.update_hash(&hc.uECC, msg, (unsigned)(sizeof(msg) - 1u));
        hc.uECC.finish_hash(&hc.uECC, dig);
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
        reverse_bytes(dig, take);
#else
        (void)take;
#endif
        if (!uECC_sign_deterministic(priv, dig, 32u, &hc.uECC, sig2, curve) ||
            memcmp(sig, sig2, sig_sz) != 0) {
            printf("FAIL %s: uECC_sign_sha256 != uECC_sign_deterministic\n", name);
            return 0;
        }

        /* Empty (NULL, 0) message */
        if (!uECC_sign_sha256(priv, (const uint8_t *)0, 0u, sig2, curve) ||
            !uECC_verify_sha256(pub, (const uint8_t *)0, 0u, sig2, curve) ||
            uECC_verify_sha256(pub, msg, 1u, sig2, curve)) {
            printf("FAIL %s: uECC_sign/verify_sha256 empty msg\n", name);
            return 0;
        }

#if uECC_SUPPORT_RECOVER_PUBKEY
        {
            uint8_t recid = 0xFFu;
            uint64_t rec_pub_w[12];
            uint8_t *rec_pub = (uint8_t *)rec_pub_w;
            if (!uECC_sign_recoverable_sha256(priv, msg, sizeof(msg) - 1u, sig2, &recid, curve) ||
                recid > 3u ||
                memcmp(sig, sig2, sig_sz) != 0) {
                printf("FAIL %s: uECC_sign_recoverable_sha256\n", name);
                return 0;
            }
            if (!uECC_recover_public_key_sha256(msg, sizeof(msg) - 1u, sig2, recid, rec_pub, curve) ||
                memcmp(rec_pub, pub, pub_sz) != 0) {
                printf("FAIL %s: uECC_recover_public_key_sha256\n", name);
                return 0;
            }
            if (uECC_recover_public_key_sha256(msg, sizeof(msg) - 1u, sig2, 4u, rec_pub, curve)) {
                printf("FAIL %s: uECC_recover_public_key_sha256 accepted recid=4\n", name);
                return 0;
            }
            if (uECC_recover_public_key_sha256(msg_tampered, sizeof(msg_tampered) - 1u, sig2, recid, rec_pub, curve) &&
                memcmp(rec_pub, pub, pub_sz) == 0) {
                printf("FAIL %s: uECC_recover_public_key_sha256 matched pub on tampered msg\n", name);
                return 0;
            }
            if (!uECC_sign_recoverable_sha256(priv, (const uint8_t *)0, 0u, sig2, &recid, curve) ||
                !uECC_recover_public_key_sha256((const uint8_t *)0, 0u, sig2, recid, rec_pub, curve) ||
                memcmp(rec_pub, pub, pub_sz) != 0) {
                printf("FAIL %s: uECC_sign/recover_sha256 empty msg\n", name);
                return 0;
            }
        }
#endif
    }
#endif /* uECC_SUPPORTS_SHA256 */

#if uECC_SUPPORTS_SHA512
    {
        uECC_SHA512_HashContext hc;
        uint8_t dig[64];
        unsigned take = (priv_sz < 64u) ? priv_sz : 64u;

        if (!uECC_sign_sha512(priv, msg, sizeof(msg) - 1u, sig, curve) ||
            !uECC_verify_sha512(pub, msg, sizeof(msg) - 1u, sig, curve)) {
            printf("FAIL %s: uECC_sign/verify_sha512\n", name);
            return 0;
        }
        if (uECC_verify_sha512(pub, msg_tampered, sizeof(msg_tampered) - 1u, sig, curve)) {
            printf("FAIL %s: uECC_verify_sha512 accepted tampered msg\n", name);
            return 0;
        }
        sig[0] ^= 0x01u;
        if (uECC_verify_sha512(pub, msg, sizeof(msg) - 1u, sig, curve)) {
            printf("FAIL %s: uECC_verify_sha512 accepted tampered sig\n", name);
            return 0;
        }
        sig[0] ^= 0x01u;

        /* Must match manual hash + uECC_sign_deterministic(). */
        uECC_SHA512_HashContext_init(&hc);
        hc.uECC.update_hash(&hc.uECC, msg, (unsigned)(sizeof(msg) - 1u));
        hc.uECC.finish_hash(&hc.uECC, dig);
#if uECC_VLI_NATIVE_LITTLE_ENDIAN
        reverse_bytes(dig, take);
#else
        (void)take;
#endif
        if (!uECC_sign_deterministic(priv, dig, 64u, &hc.uECC, sig2, curve) ||
            memcmp(sig, sig2, sig_sz) != 0) {
            printf("FAIL %s: uECC_sign_sha512 != uECC_sign_deterministic\n", name);
            return 0;
        }

        /* Empty (NULL, 0) message */
        if (!uECC_sign_sha512(priv, (const uint8_t *)0, 0u, sig2, curve) ||
            !uECC_verify_sha512(pub, (const uint8_t *)0, 0u, sig2, curve) ||
            uECC_verify_sha512(pub, msg, 1u, sig2, curve)) {
            printf("FAIL %s: uECC_sign/verify_sha512 empty msg\n", name);
            return 0;
        }

#if uECC_SUPPORT_RECOVER_PUBKEY
        {
            uint8_t recid = 0xFFu;
            uint64_t rec_pub_w[12];
            uint8_t *rec_pub = (uint8_t *)rec_pub_w;
            if (!uECC_sign_recoverable_sha512(priv, msg, sizeof(msg) - 1u, sig2, &recid, curve) ||
                recid > 3u ||
                memcmp(sig, sig2, sig_sz) != 0) {
                printf("FAIL %s: uECC_sign_recoverable_sha512\n", name);
                return 0;
            }
            if (!uECC_recover_public_key_sha512(msg, sizeof(msg) - 1u, sig2, recid, rec_pub, curve) ||
                memcmp(rec_pub, pub, pub_sz) != 0) {
                printf("FAIL %s: uECC_recover_public_key_sha512\n", name);
                return 0;
            }
            if (uECC_recover_public_key_sha512(msg, sizeof(msg) - 1u, sig2, 4u, rec_pub, curve)) {
                printf("FAIL %s: uECC_recover_public_key_sha512 accepted recid=4\n", name);
                return 0;
            }
            if (uECC_recover_public_key_sha512(msg_tampered, sizeof(msg_tampered) - 1u, sig2, recid, rec_pub, curve) &&
                memcmp(rec_pub, pub, pub_sz) == 0) {
                printf("FAIL %s: uECC_recover_public_key_sha512 matched pub on tampered msg\n", name);
                return 0;
            }
            if (!uECC_sign_recoverable_sha512(priv, (const uint8_t *)0, 0u, sig2, &recid, curve) ||
                !uECC_recover_public_key_sha512((const uint8_t *)0, 0u, sig2, recid, rec_pub, curve) ||
                memcmp(rec_pub, pub, pub_sz) != 0) {
                printf("FAIL %s: uECC_sign/recover_sha512 empty msg\n", name);
                return 0;
            }
        }
#endif
    }
#endif /* uECC_SUPPORTS_SHA512 */

    return 1;
}
#endif /* TEST_HASH_HAS_WEIERSTRASS_ECDSA */
#endif /* uECC_SUPPORTS_SHA256 || uECC_SUPPORTS_SHA512 */

#if uECC_SUPPORTS_SHA256
static int test_sha256(void) {
    static const uint8_t s_abc[3] = { 'a', 'b', 'c' };
    static const char s_448[] =
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    static const char s_896[] =
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    static const unsigned edge_lens[] = {
        0u, 1u, 54u, 55u, 56u, 57u, 63u, 64u, 65u, 119u, 120u, 128u, 192u
    };
    uECC_SHA256_HashContext ctx;
    uint8_t block_a[1000];
    uint8_t digest[32], expected[32];
    unsigned i;
    int ok = 1;

    uECC_SHA256_HashContext_init(&ctx);
    /* Verify init() leaves context immediately usable without extra init_hash(). */
    ctx.uECC.update_hash(&ctx.uECC, s_abc, 3u);
    ctx.uECC.finish_hash(&ctx.uECC, digest);
    hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", expected, 32u);
    if (memcmp(digest, expected, 32u) != 0) {
        printf("FAIL SHA-256 direct after init\n");
        return 0;
    }

    ok &= check_hash_vec("SHA-256 empty", &ctx.uECC, (const uint8_t *)0, 0u,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    ok &= check_hash_vec("SHA-256 abc", &ctx.uECC, s_abc, 3u,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    ok &= check_hash_vec("SHA-256 448-bit", &ctx.uECC,
        (const uint8_t *)s_448, (unsigned)strlen(s_448),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    ok &= check_hash_vec("SHA-256 896-bit", &ctx.uECC,
        (const uint8_t *)s_896, (unsigned)strlen(s_896),
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");

    /* 1,000,000 x 'a' */
    memset(block_a, 'a', sizeof(block_a));
    ctx.uECC.init_hash(&ctx.uECC);
    for (i = 0; i < 1000u; ++i) {
        ctx.uECC.update_hash(&ctx.uECC, block_a, (unsigned)sizeof(block_a));
    }
    ctx.uECC.finish_hash(&ctx.uECC, digest);
    hex_to_bytes("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", expected, 32u);
    if (memcmp(digest, expected, 32u) != 0) {
        printf("FAIL SHA-256 1M 'a'\n");
        ok = 0;
    }

    ok &= check_edge_lengths("SHA-256", &ctx.uECC, edge_lens,
                             (unsigned)(sizeof(edge_lens) / sizeof(edge_lens[0])));

#if uECC_SUPPORTS_ECDSA && uECC_SUPPORTS_secp256r1
    {
        /* RFC 6979 Appendix A.2.5 (P-256, SHA-256, "sample") */
        static const uint8_t msg_sample[6] = { 's', 'a', 'm', 'p', 'l', 'e' };
        uint64_t priv_w[4], pub_w[8], sig_w[8], sig2_w[8];
        uint8_t *priv = (uint8_t *)priv_w;
        uint8_t *pub = (uint8_t *)pub_w;
        uint8_t *sig = (uint8_t *)sig_w;
        uint8_t *sig2 = (uint8_t *)sig2_w;
        uint8_t hash[32], exp_r[32], exp_s[32];
        hex_to_bytes("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721", priv, 32u);
        hex_to_bytes("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716", exp_r, 32u);
        hex_to_bytes("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8", exp_s, 32u);

        ctx.uECC.init_hash(&ctx.uECC);
        ctx.uECC.update_hash(&ctx.uECC, msg_sample, 6u);
        ctx.uECC.finish_hash(&ctx.uECC, hash);

#if uECC_VLI_NATIVE_LITTLE_ENDIAN
        reverse_bytes(priv, 32u);
        reverse_bytes(hash, 32u);
        reverse_bytes(exp_r, 32u);
        reverse_bytes(exp_s, 32u);
#endif
        if (!uECC_sign_deterministic(priv, hash, 32u, &ctx.uECC, sig, uECC_secp256r1()) ||
            !uECC_compute_public_key(priv, pub, uECC_secp256r1()) ||
            !uECC_verify(pub, hash, 32u, sig, uECC_secp256r1())) {
            printf("FAIL SHA-256 RFC 6979 P-256 round-trip\n");
            ok = 0;
        }
        if (!uECC_sign_sha256(priv, msg_sample, 6u, sig2, uECC_secp256r1()) ||
            !uECC_verify_sha256(pub, msg_sample, 6u, sig2, uECC_secp256r1()) ||
            memcmp(sig, sig2, 64u) != 0) {
            printf("FAIL uECC_sign/verify_sha256 P-256 mismatch\n");
            ok = 0;
        }
#if uECC_RFC6979_CONFORMANT
        if (memcmp(sig, exp_r, 32u) != 0 || memcmp(sig + 32u, exp_s, 32u) != 0) {
            printf("FAIL SHA-256 RFC 6979 P-256 vector mismatch\n");
            ok = 0;
        }
#endif
    }
#endif /* uECC_SUPPORTS_ECDSA && uECC_SUPPORTS_secp256r1 */

    return ok;
}
#endif /* uECC_SUPPORTS_SHA256 */

#if uECC_SUPPORTS_SHA512
static int test_sha512(void) {
    static const uint8_t s_abc[3] = { 'a', 'b', 'c' };
    static const char s_896[] =
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    static const unsigned edge_lens[] = {
        0u, 1u, 110u, 111u, 112u, 113u, 115u, 116u, 127u, 128u, 129u, 239u, 240u, 256u
    };
    uECC_SHA512_HashContext ctx;
    uint8_t block_a[1000];
    uint8_t digest[64], expected[64];
    unsigned i;
    int ok = 1;

    uECC_SHA512_HashContext_init(&ctx);
    /* Verify init() leaves context immediately usable without extra init_hash(). */
    ctx.uECC.update_hash(&ctx.uECC, s_abc, 3u);
    ctx.uECC.finish_hash(&ctx.uECC, digest);
    hex_to_bytes(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        expected, 64u);
    if (memcmp(digest, expected, 64u) != 0) {
        printf("FAIL SHA-512 direct after init\n");
        return 0;
    }

    ok &= check_hash_vec("SHA-512 empty", &ctx.uECC, (const uint8_t *)0, 0u,
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
    ok &= check_hash_vec("SHA-512 abc", &ctx.uECC, s_abc, 3u,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    ok &= check_hash_vec("SHA-512 896-bit", &ctx.uECC,
        (const uint8_t *)s_896, (unsigned)strlen(s_896),
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909");

    /* 115 x 'a' (padding boundary: 112..119 mod 128 requires a second block) */
    memset(block_a, 'a', sizeof(block_a));
    ok &= check_hash_vec("SHA-512 115x'a'", &ctx.uECC, block_a, 115u,
        "eaa30f93760743ac7d0a6cb8ed5ef3b30c59097bc44d0ec337344301deba9fb9"
        "2b20c488d55de415f6aaed0df4925b42894b81d2e1cde89d91ec7f6cc67262b4");

    /* 1,000,000 x 'a' */
    ctx.uECC.init_hash(&ctx.uECC);
    for (i = 0; i < 1000u; ++i) {
        ctx.uECC.update_hash(&ctx.uECC, block_a, (unsigned)sizeof(block_a));
    }
    ctx.uECC.finish_hash(&ctx.uECC, digest);
    hex_to_bytes(
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
        "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
        expected, 64u);
    if (memcmp(digest, expected, 64u) != 0) {
        printf("FAIL SHA-512 1M 'a'\n");
        ok = 0;
    }

    ok &= check_edge_lengths("SHA-512", &ctx.uECC, edge_lens,
                             (unsigned)(sizeof(edge_lens) / sizeof(edge_lens[0])));

#if uECC_SUPPORTS_ECDSA && uECC_SUPPORTS_secp256r1
    {
        /* RFC 6979 Appendix A.2.5 (P-256, SHA-512, "sample") */
        static const uint8_t msg_sample[6] = { 's', 'a', 'm', 'p', 'l', 'e' };
        uint64_t priv_w[4], pub_w[8], sig_w[8], sig2_w[8];
        uint8_t *priv = (uint8_t *)priv_w;
        uint8_t *pub = (uint8_t *)pub_w;
        uint8_t *sig = (uint8_t *)sig_w;
        uint8_t *sig2 = (uint8_t *)sig2_w;
        uint8_t hash[64], exp_r[32], exp_s[32];
        hex_to_bytes("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721", priv, 32u);
        hex_to_bytes("8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f00", exp_r, 32u);
        hex_to_bytes("2362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe", exp_s, 32u);

        ctx.uECC.init_hash(&ctx.uECC);
        ctx.uECC.update_hash(&ctx.uECC, msg_sample, 6u);
        ctx.uECC.finish_hash(&ctx.uECC, hash);

#if uECC_VLI_NATIVE_LITTLE_ENDIAN
        reverse_bytes(priv, 32u);
        reverse_bytes(hash, 32u);
        reverse_bytes(exp_r, 32u);
        reverse_bytes(exp_s, 32u);
#endif
        if (!uECC_sign_deterministic(priv, hash, 64u, &ctx.uECC, sig, uECC_secp256r1()) ||
            !uECC_compute_public_key(priv, pub, uECC_secp256r1()) ||
            !uECC_verify(pub, hash, 64u, sig, uECC_secp256r1())) {
            printf("FAIL SHA-512 RFC 6979 P-256 round-trip\n");
            ok = 0;
        }
        if (!uECC_sign_sha512(priv, msg_sample, 6u, sig2, uECC_secp256r1()) ||
            !uECC_verify_sha512(pub, msg_sample, 6u, sig2, uECC_secp256r1()) ||
            memcmp(sig, sig2, 64u) != 0) {
            printf("FAIL uECC_sign/verify_sha512 P-256 mismatch\n");
            ok = 0;
        }
#if uECC_RFC6979_CONFORMANT
        if (memcmp(sig, exp_r, 32u) != 0 || memcmp(sig + 32u, exp_s, 32u) != 0) {
            printf("FAIL SHA-512 RFC 6979 P-256 vector mismatch\n");
            ok = 0;
        }
#endif
    }
#endif /* uECC_SUPPORTS_ECDSA && uECC_SUPPORTS_secp256r1 */

#if uECC_SUPPORTS_ECDSA && uECC_SUPPORTS_secp384r1
    {
        /* RFC 6979 Appendix A.2.6 (P-384, SHA-512, "sample") */
        static const uint8_t msg_sample[6] = { 's', 'a', 'm', 'p', 'l', 'e' };
        uint64_t priv_w[6], pub_w[12], sig_w[12], sig2_w[12];
        uint8_t *priv = (uint8_t *)priv_w;
        uint8_t *pub = (uint8_t *)pub_w;
        uint8_t *sig = (uint8_t *)sig_w;
        uint8_t *sig2 = (uint8_t *)sig2_w;
        uint8_t hash[64], exp_r[48], exp_s[48];
        hex_to_bytes("6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5", priv, 48u);
        hex_to_bytes("ed0959d5880ab2d869ae7f6c2915c6d60f96507f9cb3e047c0046861da4a799cfe30f35cc900056d7c99cd7882433709", exp_r, 48u);
        hex_to_bytes("512c8cceee3890a84058ce1e22dbc2198f42323ce8aca9135329f03c068e5112dc7cc3ef3446defceb01a45c2667fdd5", exp_s, 48u);

        ctx.uECC.init_hash(&ctx.uECC);
        ctx.uECC.update_hash(&ctx.uECC, msg_sample, 6u);
        ctx.uECC.finish_hash(&ctx.uECC, hash);

#if uECC_VLI_NATIVE_LITTLE_ENDIAN
        reverse_bytes(priv, 48u);
        reverse_bytes(hash, 48u);
        reverse_bytes(exp_r, 48u);
        reverse_bytes(exp_s, 48u);
#endif
        if (!uECC_sign_deterministic(priv, hash, 64u, &ctx.uECC, sig, uECC_secp384r1()) ||
            !uECC_compute_public_key(priv, pub, uECC_secp384r1()) ||
            !uECC_verify(pub, hash, 64u, sig, uECC_secp384r1())) {
            printf("FAIL SHA-512 RFC 6979 P-384 round-trip\n");
            ok = 0;
        }
        if (!uECC_sign_sha512(priv, msg_sample, 6u, sig2, uECC_secp384r1()) ||
            !uECC_verify_sha512(pub, msg_sample, 6u, sig2, uECC_secp384r1()) ||
            memcmp(sig, sig2, 96u) != 0) {
            printf("FAIL uECC_sign/verify_sha512 P-384 mismatch\n");
            ok = 0;
        }
#if uECC_RFC6979_CONFORMANT
        if (memcmp(sig, exp_r, 48u) != 0 || memcmp(sig + 48u, exp_s, 48u) != 0) {
            printf("FAIL SHA-512 RFC 6979 P-384 vector mismatch\n");
            ok = 0;
        }
#endif
    }
#endif /* uECC_SUPPORTS_ECDSA && uECC_SUPPORTS_secp384r1 */

    return ok;
}
#endif /* uECC_SUPPORTS_SHA512 */

int main(void) {
    int ok = 1;
#if uECC_SUPPORTS_SHA256
    ok &= test_sha256();
#endif
#if uECC_SUPPORTS_SHA512
    ok &= test_sha512();
#endif
#if TEST_HASH_HAS_WEIERSTRASS_ECDSA && (uECC_SUPPORTS_SHA256 || uECC_SUPPORTS_SHA512)
#if uECC_SUPPORTS_secp160r1
    ok &= check_curve_wrappers("secp160r1", uECC_secp160r1());
#endif
#if uECC_SUPPORTS_secp192r1
    ok &= check_curve_wrappers("secp192r1", uECC_secp192r1());
#endif
#if uECC_SUPPORTS_secp224r1
    ok &= check_curve_wrappers("secp224r1", uECC_secp224r1());
#endif
#if uECC_SUPPORTS_secp256r1
    ok &= check_curve_wrappers("secp256r1", uECC_secp256r1());
#endif
#if uECC_SUPPORTS_secp256k1
    ok &= check_curve_wrappers("secp256k1", uECC_secp256k1());
#endif
#if uECC_SUPPORTS_secp384r1
    ok &= check_curve_wrappers("secp384r1", uECC_secp384r1());
#endif
#if uECC_SUPPORTS_brainpoolP256r1
    ok &= check_curve_wrappers("brainpoolP256r1", uECC_brainpoolP256r1());
#endif
#if uECC_SUPPORTS_brainpoolP384r1
    ok &= check_curve_wrappers("brainpoolP384r1", uECC_brainpoolP384r1());
#endif
#endif /* TEST_HASH_HAS_WEIERSTRASS_ECDSA && (uECC_SUPPORTS_SHA256 || uECC_SUPPORTS_SHA512) */
    if (!ok) {
        printf("Hash context tests FAILED\n");
        return 1;
    }
    printf("Hash context tests PASSED\n");
    return 0;
}
