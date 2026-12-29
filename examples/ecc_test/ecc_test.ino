#include <uECC.h>

// WARNING: DEMO ONLY — NOT CRYPTOGRAPHICALLY SECURE!
// Reading an unconnected ADC pin produces biased, low-entropy, and externally influenceable bits.
// Do NOT copy this RNG into production code; use a hardware TRNG / CSPRNG instead.
static int RNG(uint8_t *dest, unsigned size) {
  // Use the least-significant bits from the ADC for an unconnected pin (or connected to a source of
  // random noise). Bounded so an unused/tied pin cannot hang forever.
  while (size) {
    uint8_t val = 0;
    for (unsigned i = 0; i < 8; ++i) {
      int init = analogRead(0);
      unsigned count = 0;
      while (analogRead(0) == init && count < 256) {
        ++count;
      }

      if (count == 0) {
        val = (uint8_t)((val << 1) | (init & 0x01));
      } else {
        val = (uint8_t)((val << 1) | (count & 0x01));
      }
    }
    *dest = val;
    ++dest;
    --size;
  }
  return 1;
}

#if uECC_SUPPORTS_secp256r1
static void test_secp256r1() {
  uECC_Curve curve = uECC_secp256r1();
  uint8_t private1[32];
  uint8_t public1[64];
  unsigned long a, b;

  Serial.println(F("--- secp256r1 ---"));

  a = millis();
  if (!uECC_make_key(public1, private1, curve)) {
    Serial.println(F("uECC_make_key() failed (1)"));
    return;
  }
  b = millis();
  Serial.print(F("Made key 1 in ")); Serial.print(b - a); Serial.println(F(" ms"));

  {
    uint8_t private2[32];
    uint8_t public2[64];
    uint8_t secret1[32];
    uint8_t secret2[32];

    a = millis();
    if (!uECC_make_key(public2, private2, curve)) {
      Serial.println(F("uECC_make_key() failed (2)"));
      return;
    }
    b = millis();
    Serial.print(F("Made key 2 in ")); Serial.print(b - a); Serial.println(F(" ms"));

    a = millis();
    int r = uECC_shared_secret(public2, private1, secret1, curve);
    b = millis();
    Serial.print(F("Shared secret 1 in ")); Serial.print(b - a); Serial.println(F(" ms"));
    if (!r) {
      Serial.println(F("uECC_shared_secret() failed (1)"));
      return;
    }

    a = millis();
    r = uECC_shared_secret(public1, private2, secret2, curve);
    b = millis();
    Serial.print(F("Shared secret 2 in ")); Serial.print(b - a); Serial.println(F(" ms"));
    if (!r) {
      Serial.println(F("uECC_shared_secret() failed (2)"));
      return;
    }

    if (memcmp(secret1, secret2, sizeof(secret1)) != 0) {
      Serial.println(F("Shared secrets are not identical!"));
      return;
    }
    Serial.println(F("Shared secrets are identical"));
  }

#if uECC_SUPPORT_COMPRESSED_POINT
  {
    uint8_t compressed[33];
    uint8_t decompressed[64];

    uECC_compress(public1, compressed, curve);
    a = millis();
    int ok = uECC_decompress(compressed, decompressed, curve);
    b = millis();
    Serial.print(F("Decompress in ")); Serial.print(b - a); Serial.println(F(" ms"));
    if (!ok || memcmp(public1, decompressed, sizeof(public1)) != 0) {
      Serial.println(F("Point compress/decompress failed!"));
      return;
    }
    Serial.println(F("Compress/decompress OK"));
  }
#endif

#if uECC_SUPPORTS_ECDSA
  {
    uint8_t hash[32];
    uint8_t sig[64];
    memset(hash, 0xA5, sizeof(hash));

    a = millis();
    int ok = uECC_sign(private1, hash, sizeof(hash), sig, curve);
    b = millis();
    Serial.print(F("ECDSA sign in ")); Serial.print(b - a); Serial.println(F(" ms"));
    if (!ok) {
      Serial.println(F("uECC_sign() failed!"));
      return;
    }

    a = millis();
    ok = uECC_verify(public1, hash, sizeof(hash), sig, curve);
    b = millis();
    Serial.print(F("ECDSA verify in ")); Serial.print(b - a); Serial.println(F(" ms"));
    if (!ok) {
      Serial.println(F("uECC_verify() failed!"));
      return;
    }
    Serial.println(F("ECDSA sign/verify OK"));
  }
#if uECC_SUPPORTS_SHA256
  {
    static const uint8_t msg[] = "micro-ecc Arduino SHA-256 test";
    uint8_t sig[64];

    a = millis();
    int ok = uECC_sign_sha256(private1, msg, sizeof(msg) - 1, sig, curve);
    b = millis();
    Serial.print(F("ECDSA-SHA256 sign in ")); Serial.print(b - a); Serial.println(F(" ms"));
    if (!ok) {
      Serial.println(F("uECC_sign_sha256() failed!"));
      return;
    }

    a = millis();
    ok = uECC_verify_sha256(public1, msg, sizeof(msg) - 1, sig, curve);
    b = millis();
    Serial.print(F("ECDSA-SHA256 verify in ")); Serial.print(b - a); Serial.println(F(" ms"));
    if (!ok) {
      Serial.println(F("uECC_verify_sha256() failed!"));
      return;
    }
    Serial.println(F("ECDSA-SHA256 sign/verify OK"));
  }
#endif
#endif
}
#endif /* uECC_SUPPORTS_secp256r1 */

#if uECC_SUPPORTS_x25519
static void test_x25519() {
  uint8_t private1[32], public1[32];
  uint8_t private2[32], public2[32];
  uint8_t secret1[32], secret2[32];
  unsigned long a, b;

  Serial.println(F("--- X25519 ---"));

  a = millis();
  if (!uECC_x25519_make_key(public1, private1)) {
    Serial.println(F("uECC_x25519_make_key() failed (1)"));
    return;
  }
  b = millis();
  Serial.print(F("X25519 key 1 in ")); Serial.print(b - a); Serial.println(F(" ms"));

  if (!uECC_x25519_make_key(public2, private2)) {
    Serial.println(F("uECC_x25519_make_key() failed (2)"));
    return;
  }

  a = millis();
  int r1 = uECC_x25519_shared_secret(public2, private1, secret1);
  b = millis();
  Serial.print(F("X25519 shared secret in ")); Serial.print(b - a); Serial.println(F(" ms"));
  int r2 = uECC_x25519_shared_secret(public1, private2, secret2);

  if (!r1 || !r2 || memcmp(secret1, secret2, sizeof(secret1)) != 0) {
    Serial.println(F("X25519 shared secret failed!"));
    return;
  }
  Serial.println(F("X25519 shared secrets are identical"));
}
#endif /* uECC_SUPPORTS_x25519 */

#if uECC_SUPPORTS_ed25519
static void test_ed25519() {
  static const uint8_t msg[] = "micro-ecc Arduino Ed25519 test";
  uint8_t private_key[32];
  uint8_t public_key[32];
  uint8_t sig[64];
  unsigned long a, b;

  Serial.println(F("--- Ed25519 ---"));

  a = millis();
  if (!uECC_ed25519_make_key(public_key, private_key)) {
    Serial.println(F("uECC_ed25519_make_key() failed!"));
    return;
  }
  b = millis();
  Serial.print(F("Ed25519 keygen in ")); Serial.print(b - a); Serial.println(F(" ms"));

  a = millis();
  uECC_ed25519_sign_with_public_key(private_key, public_key, msg, sizeof(msg) - 1, sig);
  b = millis();
  Serial.print(F("Ed25519 sign in ")); Serial.print(b - a); Serial.println(F(" ms"));

  a = millis();
  int ok = uECC_ed25519_verify(public_key, msg, sizeof(msg) - 1, sig);
  b = millis();
  Serial.print(F("Ed25519 verify in ")); Serial.print(b - a); Serial.println(F(" ms"));
  if (!ok) {
    Serial.println(F("Ed25519 verify failed!"));
    return;
  }
  Serial.println(F("Ed25519 sign/verify OK"));
}
#endif /* uECC_SUPPORTS_ed25519 */

void setup() {
  Serial.begin(115200);
  Serial.println(F("Testing micro-ecc"));
  uECC_set_rng(&RNG);
}

void loop() {
#if uECC_SUPPORTS_secp256r1
  test_secp256r1();
#endif
#if uECC_SUPPORTS_x25519
  test_x25519();
#endif
#if uECC_SUPPORTS_ed25519
  test_ed25519();
#endif
  Serial.println();
  delay(1000);
}
