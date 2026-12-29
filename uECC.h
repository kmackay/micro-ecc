/* Copyright 2014, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_H_
#define _UECC_H_

#include <stddef.h>
#include <stdint.h>

/* Library version (semantic versioning).
   uECC_VERSION encodes MAJOR * 10000 + MINOR * 100 + PATCH for #if comparisons
   (e.g. #if uECC_VERSION >= 20101). */
#define uECC_VERSION_MAJOR 2
#define uECC_VERSION_MINOR 1
#define uECC_VERSION_PATCH 1
#define uECC_VERSION_STRING "2.1.1"
#define uECC_VERSION ((uECC_VERSION_MAJOR * 10000) + (uECC_VERSION_MINOR * 100) + uECC_VERSION_PATCH)

/* Platform selection options.
If uECC_PLATFORM is not defined, the code will try to guess it based on compiler macros.
Possible values for uECC_PLATFORM are defined below: */
#define uECC_arch_other 0
#define uECC_x86        1
#define uECC_x86_64     2
#define uECC_arm        3
#define uECC_arm_thumb  4
#define uECC_arm_thumb2 5
#define uECC_arm64      6
#define uECC_avr        7
#define uECC_msp430     8
#define uECC_pic18      9
#define uECC_pic24      10
#define uECC_mips       11
#define uECC_dspic33a   12
#define uECC_riscv32    13
#define uECC_riscv64    14

/* Platform notes:
 * MSP430 and MSP430X (CPUX; small and large memory models, selected with the compiler
   options) use the same platform, uECC_msp430, with assembly code.

 * PIC18 with Microchip's XC8 compiler uses the platform uECC_pic18, with assembly code. See
   README.md for the requirements (XC8 stack model, interrupts, RAM pointers with uECC_vli.h).

 * 16-bit PICs (PIC24, dsPIC30 and dsPIC33, except the 32-bit dsPIC33A) with Microchip's XC16 or
   XC-DSC compiler use the platform uECC_pic24, with assembly code (see README.md).

 * The dsPIC33A (32-bit DSC core) with Microchip's XC-DSC compiler uses the platform uECC_dspic33a,
   with assembly code (see README.md).

 * 32-bit and 64-bit RISC-V with the M extension (RV32IM(C)/RV32IMAC, 32 registers, and
   RV64IM(C)/RV64IMAC) with a GNU-compatible compiler use uECC_riscv32 (uECC_WORD_SIZE == 4)
   and uECC_riscv64 (uECC_WORD_SIZE == 8) with inline assembly, automatically leveraging
   Zba/Zbb bitmanip and RVV vector extensions when enabled. RV32EM cores fall back to
   portable C with hardware multiply, and M-less RV32I/RV32E/RV64I cores fall back to
   portable C paired with constant-time software-multiply inline assembly at level >= 1.

 * ARM64 (AArch64) with a GNU-compatible compiler uses uECC_arm64 (uECC_WORD_SIZE == 8)
   with native 64-bit inline assembly, 62-bit SafeGCD, SHA-256/512 asm (L3+), and
   desktop fixed-base tables (L6).

 * x86-64 with a GNU-compatible compiler uses uECC_x86_64 (uECC_WORD_SIZE == 8) with
   inline assembly (baseline mulq/adcq, BMI2+ADX, AVX-512 IFMA, AVX2/SHA-NI) and
   automatic runtime CPUID dispatch at L4+ (uECC_X64_RUNTIME_DISPATCH). */

/* If desired, you can define uECC_WORD_SIZE as appropriate for your platform (1, 2, 4, or 8
bytes). If uECC_WORD_SIZE is not explicitly defined then it will be automatically set based on
your platform. Note that embedded assembly platforms force uECC_WORD_SIZE to their required
native width (see types.h). */

/* Optimization level; trade speed for code size.
   Larger values produce code that is faster but larger.
   Currently supported values are 0 - 6; 0 is unusably slow for most applications.
   Each level 1 - 6 monotonically increases code size and reduces execution time
   (see README.md and OPTIMIZATION.md for the per-architecture breakdown). */
#ifndef uECC_OPTIMIZATION_LEVEL
    #define uECC_OPTIMIZATION_LEVEL 2
#endif

/* uECC_CONSTANT_TIME - Must be 0 or 1 (other values emit a compile-time #error). When 1,
   all operations on secret data (uECC_shared_secret, uECC_make_key, uECC_compute_public_key,
   the secret inputs of uECC_sign* — including deterministic, recoverable, and SHA wrappers —
   the scalar of uECC_point_mult, plus uECC_x25519* and uECC_ed25519*_sign / key derivation)
   execute in constant time on supported architectures (x86-64, ARM64, ARM, AVR, MSP430,
   PIC18, PIC24/dsPIC, dsPIC33A, MIPS32, RISC-V RV32/RV64), without requiring an RNG for
   blinding. Note that uECC_point_mult() treats its input point as public (only scalar is
   secret, matching uECC_shared_secret()). Requires uECC_OPTIMIZATION_LEVEL >= 1 (level 0
   with uECC_CONSTANT_TIME=1 emits a compile-time #error).
   Hardware multiplier caveat: uECC_CONSTANT_TIME=1 assumes fixed-latency multiply instructions
   on the target core (true on Cortex-M0/M0+/M4/M7/M33, AVR, MSP430, PIC18, PIC24/dsPIC,
   dsPIC33A, MIPS32 fixed-latency or PIC32 fast-MDU cores with uECC's M4K padding, x86-64, and
   fixed-latency RISC-V M cores). Cores with operand-dependent early-out hardware multipliers —
   specifically ARM Cortex-M3 (UMULL/UMLAL/SMULL/SMLAL, 3-5 cycles), legacy ARMv4T/v5TE,
   area-optimized MIPS32 cores with an iterative multi-cycle MDU, and area-optimized RISC-V cores
   without Zkt / fixed-latency M — can exhibit microarchitectural multiply timing variation even
   with uECC_CONSTANT_TIME=1. M-less RISC-V cores (RV32I/RV32E/RV64I, without __riscv_mul)
   use branchless constant-time shift-and-add inline assembly on GCC/Clang at level >= 1
   (non-GNU compilers without __riscv_mul emit a compile-time #error with uECC_CONSTANT_TIME=1).
   Defaults to 0, where low-level Weierstrass primitives (modular addition/subtraction,
   reduction, and modular inversion) may use faster/smaller variable-time implementations
   protected by mandatory RNG blinding (projective Z and ECDSA k blinding; secret Weierstrass
   operations fail closed if no RNG is set via uECC_set_rng()). Unblinded X25519/Ed25519
   secret inversions always remain constant-time regardless of uECC_CONSTANT_TIME. */
#ifndef uECC_CONSTANT_TIME
    #define uECC_CONSTANT_TIME 0
#endif

/* uECC_CACHE_SAFE - If nonzero, eliminates secret-dependent memory-access and pointer-swapping
   patterns that can leak via data caches on cached CPUs (disables Weierstrass/X25519 pointer
   XOR swaps in favor of fixed-address word-level conditional swaps, and avoids secret-dependent
   buffer swapping in uECC_vli_mmod() under uECC_CONSTANT_TIME=1).
   Defaults to 1 on desktop targets (x86-64 and ARM64) and 0 on embedded/other targets (see
   optimization-levels.inc). Define as 1 to opt in on cached embedded cores (e.g. Cortex-A/R,
   Cortex-M7/M55/M85, cached MIPS/RISC-V, 32-bit x86), or as 0 to opt out on desktop. */

#if defined(uECC_VLI_NATIVE_LITTLE_ENDIAN) && uECC_VLI_NATIVE_LITTLE_ENDIAN
    #error "uECC_VLI_NATIVE_LITTLE_ENDIAN is no longer supported; Weierstrass APIs always use big-endian byte order."
#endif

/* Curve support selection. Set to 0 to remove that curve. */
#ifndef uECC_SUPPORTS_secp160r1
    #define uECC_SUPPORTS_secp160r1 1
#endif
#ifndef uECC_SUPPORTS_secp192r1
    #define uECC_SUPPORTS_secp192r1 1
#endif
#ifndef uECC_SUPPORTS_secp224r1
    #define uECC_SUPPORTS_secp224r1 1
#endif
#ifndef uECC_SUPPORTS_secp256r1
    #define uECC_SUPPORTS_secp256r1 1
#endif
#ifndef uECC_SUPPORTS_secp256k1
    #define uECC_SUPPORTS_secp256k1 1
#endif
/* secp384r1 is disabled by default to avoid increasing uECC_MAX_WORDS (stack/RAM) and
   safegcd workspace for builds that only use <= 256-bit curves. Set to 1 to enable. */
#ifndef uECC_SUPPORTS_secp384r1
    #define uECC_SUPPORTS_secp384r1 0
#endif
/* Brainpool curves (RFC 5639) are disabled by default to avoid code-size overhead
   and (for brainpoolP384r1) larger uECC_MAX_WORDS / stack usage when unused.
   Set to 1 to enable. */
#ifndef uECC_SUPPORTS_brainpoolP256r1
    #define uECC_SUPPORTS_brainpoolP256r1 0
#endif
#ifndef uECC_SUPPORTS_brainpoolP384r1
    #define uECC_SUPPORTS_brainpoolP384r1 0
#endif
/* X25519 (Curve25519 ECDH, RFC 7748) is disabled by default to avoid code-size overhead
   when unused. Set to 1 to enable uECC_x25519_*() functions. */
#ifndef uECC_SUPPORTS_x25519
    #define uECC_SUPPORTS_x25519 0
#endif
/* Ed25519 (Curve25519 EdDSA signatures, RFC 8032) is disabled by default to avoid
   code-size overhead when unused. Set to 1 to enable uECC_ed25519_*() functions. */
#ifndef uECC_SUPPORTS_ed25519
    #define uECC_SUPPORTS_ed25519 0
#endif
/* Built-in constant-time SHA-512 for Ed25519 (default 1). Define as 0 to supply external
   uECC_sha512_init / uECC_sha512_update / uECC_sha512_final functions (and optional
   uECC_SHA512_CTX_SIZE, default 216 bytes). */
#ifndef uECC_ED25519_BUILTIN_SHA512
    #define uECC_ED25519_BUILTIN_SHA512 1
#endif
#ifndef uECC_SHA512_CTX_SIZE
    #define uECC_SHA512_CTX_SIZE 216
#endif
/* Optional RFC 8032 Ed25519ctx and Ed25519ph (prehashed) functions
   (uECC_ed25519ctx_sign[_with_public_key]/verify and uECC_ed25519ph_sign[_with_public_key]/verify).
   Disabled by default. */
#ifndef uECC_SUPPORT_ED25519_CONTEXT
    #define uECC_SUPPORT_ED25519_CONTEXT 0
#endif

/* Specifies whether ECDSA functions (uECC_sign, uECC_sign_deterministic, uECC_verify,
   and optional recovery/normalization) are compiled in. Set to 0 to exclude ECDSA code
   and curve-table ROM when only ECDH is needed. */
#ifndef uECC_SUPPORTS_ECDSA
    #define uECC_SUPPORTS_ECDSA 1
#endif

/* Optional built-in SHA-256 and SHA-512 uECC_HashContext adapters for
   uECC_sign_deterministic() (or general hashing), plus raw-message ECDSA helpers
   (uECC_sign_sha256/512, uECC_verify_sha256/512, and recoverable/recovery variants
   when uECC_SUPPORT_RECOVER_PUBKEY is enabled). Disabled by default so projects
   with an existing hash library incur zero code-size overhead. When uECC_SUPPORTS_ed25519
   and uECC_ED25519_BUILTIN_SHA512 are also enabled, uECC_SUPPORTS_SHA512 shares the
   same internal SHA-512 implementation. */
#ifndef uECC_SUPPORTS_SHA256
    #define uECC_SUPPORTS_SHA256 0
#endif
#ifndef uECC_SUPPORTS_SHA512
    #define uECC_SUPPORTS_SHA512 0
#endif

/* Specifies whether compressed point format is supported.
   Set to 0 to disable point compression/decompression functions. */
#ifndef uECC_SUPPORT_COMPRESSED_POINT
    #define uECC_SUPPORT_COMPRESSED_POINT 1
#endif

/* Specifies whether ECDSA recoverable signing, public key recovery, and recoverable
   verification (uECC_sign_recoverable, uECC_sign_deterministic_recoverable,
   uECC_recover_public_key, and uECC_verify_recoverable) are compiled in.
   Disabled by default to avoid code-size overhead when unused. Set to 1 to enable. */
#ifndef uECC_SUPPORT_RECOVER_PUBKEY
    #define uECC_SUPPORT_RECOVER_PUBKEY 0
#endif

/* Specifies whether ECDSA low-S signature normalization (uECC_normalize_signature) is compiled in.
   Disabled by default to avoid code-size overhead when unused. Set to 1 to enable. */
#ifndef uECC_SUPPORT_NORMALIZE_SIGNATURE
    #define uECC_SUPPORT_NORMALIZE_SIGNATURE 0
#endif

/* uECC_RFC6979_CONFORMANT - If enabled (defined as nonzero, the default),
   uECC_sign_deterministic() follows RFC 6979 strictly (using int2octets(x),
   bits2octets(H(m)), and big-endian bits2int(T)). Define as 0 only for legacy
   backwards compatibility with earlier versions of micro-ecc; in legacy mode,
   generated nonces depend on host endianness / uECC_WORD_SIZE and secp160r1
   absorbs only 20 of the 21 private-key bytes (keys differing only in the
   final byte reuse nonces). New code should leave this set to 1. */
#ifndef uECC_RFC6979_CONFORMANT
    #define uECC_RFC6979_CONFORMANT 1
#endif

struct uECC_Curve_t;
typedef const struct uECC_Curve_t * uECC_Curve;

#ifdef __cplusplus
extern "C"
{
#endif

#if uECC_SUPPORTS_secp160r1
uECC_Curve uECC_secp160r1(void);
#endif
#if uECC_SUPPORTS_secp192r1
uECC_Curve uECC_secp192r1(void);
#endif
#if uECC_SUPPORTS_secp224r1
uECC_Curve uECC_secp224r1(void);
#endif
#if uECC_SUPPORTS_secp256r1
uECC_Curve uECC_secp256r1(void);
#endif
#if uECC_SUPPORTS_secp256k1
uECC_Curve uECC_secp256k1(void);
#endif
#if uECC_SUPPORTS_secp384r1
uECC_Curve uECC_secp384r1(void);
#endif
#if uECC_SUPPORTS_brainpoolP256r1
uECC_Curve uECC_brainpoolP256r1(void);
#endif
#if uECC_SUPPORTS_brainpoolP384r1
uECC_Curve uECC_brainpoolP384r1(void);
#endif

/* uECC_RNG_Function type
The RNG function should fill 'size' random bytes into 'dest'. It should return 1 if
'dest' was filled with random data, or 0 if the random data could not be generated.
The filled-in values should be either truly random, or from a cryptographically-secure PRNG.

A correctly functioning RNG function must be set (using uECC_set_rng()) before calling
uECC_make_key(), uECC_sign(), uECC_sign_recoverable(), uECC_x25519_make_key(),
uECC_ed25519_make_key(), or uECC_generate_random_int().

When uECC_CONSTANT_TIME is 0 (the default), a correctly functioning RNG function is also
REQUIRED for Weierstrass secret-key operations — uECC_shared_secret(),
uECC_compute_public_key(), uECC_sign_deterministic*(), uECC_sign*_sha*(), and
uECC_point_mult() — to blind projective Z and ECDSA k inversions; these functions fail closed
if no RNG is set. When uECC_CONSTANT_TIME is nonzero, an RNG is optional for those functions
and, if set, still applies random blinding for additional power/EM (DPA) resistance.
X25519 and Ed25519 non-keygen secret operations (uECC_x25519_public_key(),
uECC_x25519_shared_secret(), uECC_ed25519_public_key(), and uECC_ed25519*_sign*()) also
opportunistically randomize projective Z when an RNG is set for DPA resistance, falling back
to Z = 1 (without failing) if no RNG is set or if the RNG fails.

A correct RNG function is set by default when building for Windows, Linux, macOS, other Unix
systems, RIOT OS (note: RIOT's random_bytes() must be backed by a cryptographic PRNG module
such as prng_sha256prng or hwrng rather than a non-cryptographic default PRNG), or Nordic nRF52
(with nrf_crypto_rng). If you are building on another
POSIX-compliant system that supports /dev/urandom, you can define uECC_POSIX (to 1)
to use the predefined RNG, or define uECC_POSIX=0 on Unix to disable it. For other embedded
platforms there is no predefined RNG function;
you must provide your own.
*/
typedef int (*uECC_RNG_Function)(uint8_t *dest, unsigned size);

/* uECC_set_rng() function.
Set the function that will be used to generate random bytes. The RNG function should
return 1 if the random data was generated, or 0 if the random data could not be generated.

On platforms where there is no predefined RNG function (eg embedded platforms), this must
be called before key-generation or randomized signing functions — and, when
uECC_CONSTANT_TIME is 0, before any Weierstrass secret-key operation (uECC_shared_secret(),
uECC_compute_public_key(), uECC_sign_deterministic*(), uECC_sign*_sha*(), uECC_point_mult()).

Thread safety: uECC_set_rng() updates a non-atomic global function pointer and should be called
once during initialization before concurrent cryptographic operations begin.

On PIC18 with XC8, the RNG function should not have local variables of its own (it can call
another function that does the work): XC8 v3.10 can place the local variables of a function that
is called through a function pointer on top of its parameters.

Inputs:
    rng_function - The function that will be used to generate random bytes.
*/
void uECC_set_rng(uECC_RNG_Function rng_function);

/* uECC_get_rng() function.

Returns the function that will be used to generate random bytes.
*/
uECC_RNG_Function uECC_get_rng(void);

/* uECC_curve_private_key_size() function.

Returns the size of a private key for the curve in bytes.
*/
int uECC_curve_private_key_size(uECC_Curve curve);

/* uECC_curve_public_key_size() function.

Returns the size of a public key for the curve in bytes.
*/
int uECC_curve_public_key_size(uECC_Curve curve);

/* Buffer aliasing: Unless a function explicitly documents in-place operation (such as
uECC_normalize_signature()), output buffers must not overlap input buffers or each other. */

/* uECC_make_key() function.
Create a public/private key pair.

Outputs:
    public_key  - Will be filled in with the public key. Must be at least 2 * the curve size
                  (in bytes) long. For example, if the curve is secp256r1, public_key must be 64
                  bytes long.
    private_key - Will be filled in with the private key. Must be as long as the curve order; this
                  is typically the same as the curve size, except for secp160r1. For example, if the
                  curve is secp256r1, private_key must be 32 bytes long.

                  For secp160r1, private_key must be 21 bytes long! Note that the first byte will
                  almost always be 0 (there is about a 1 in 2^80 chance of it being non-zero).

Returns 1 if the key pair was generated successfully, 0 if an error occurred.
*/
int uECC_make_key(uint8_t *public_key, uint8_t *private_key, uECC_Curve curve);

/* uECC_shared_secret() function.
Compute a shared secret given your secret key and someone else's public key. The remote public key
is validated internally before scalar multiplication (rejecting infinity, out-of-range coordinates,
and off-curve points). On any error, secret is zeroed and 0 is returned.
Note: It is recommended that you hash the result of uECC_shared_secret() before using it for
symmetric encryption or HMAC.

Inputs:
    public_key  - The public key of the remote party.
    private_key - Your private key. Must be a valid private key in [1, n - 1] (as produced by
                  uECC_make_key() or validated with uECC_compute_public_key()); out-of-range
                  private keys are not checked.

Outputs:
    secret - Will be filled in with the shared secret value (or zeroed on error). Must be the same
             size as the curve size; for example, if the curve is secp256r1, secret must be 32
             bytes long.

Note: The edge-case scalars 1, n - 2, and n - 1 (where n is the curve order) are not supported
by the Co-Z Montgomery ladder path (used when uECC_MULT_WINDOW is 0, which depends on
uECC_OPTIMIZATION_LEVEL) and will cause uECC_shared_secret() to fail (return 0).

When uECC_CONSTANT_TIME is 0, an RNG must be set via uECC_set_rng() (returns 0 if unset).

Returns 1 if the shared secret was generated successfully, 0 if an error occurred.
*/
int uECC_shared_secret(const uint8_t *public_key,
                       const uint8_t *private_key,
                       uint8_t *secret,
                       uECC_Curve curve);

#if uECC_SUPPORT_COMPRESSED_POINT
/* uECC_compress() function.
Compress a public key.

Inputs:
    public_key - The public key to compress.

Outputs:
    compressed - Will be filled in with the compressed public key. Must be at least
                 (curve size + 1) bytes long (e.g., 33 bytes for secp256r1) and must not
                 overlap public_key.
*/
void uECC_compress(const uint8_t *public_key, uint8_t *compressed, uECC_Curve curve);

/* uECC_decompress() function.
Decompress and validate a compressed public key.

Checks that compressed[0] is 0x02 or 0x03, that x < p, and that x^3 + a*x + b is a non-zero
quadratic residue modulo p (rejecting off-curve / quadratic-twist inputs). On failure, public_key
is zeroed and 0 is returned.

Inputs:
    compressed - The compressed public key. Must be (curve size + 1) bytes long and start with
                 0x02 or 0x03 (as produced by uECC_compress()).

Outputs:
    public_key - Will be filled in with the decompressed public key (or zeroed on error).

Returns 1 if decompression succeeded and the resulting point is valid, 0 otherwise.
*/
int uECC_decompress(const uint8_t *compressed, uint8_t *public_key, uECC_Curve curve);
#endif /* uECC_SUPPORT_COMPRESSED_POINT */

/* uECC_valid_public_key() function.
Check to see if a public key is valid (not infinity, 0 <= x, y < p, and y^2 == x^3 + a*x + b).

Note that uECC_shared_secret(), uECC_verify*(), and uECC_decompress() also validate public keys
internally; uECC_valid_public_key() can be used for explicit upfront validation.

Inputs:
    public_key - The public key to check.

Returns 1 if the public key is valid, 0 if it is invalid.
*/
int uECC_valid_public_key(const uint8_t *public_key, uECC_Curve curve);

/* uECC_compute_public_key() function.
Compute the corresponding public key for a private key.

Inputs:
    private_key - The private key to compute the public key for

Outputs:
    public_key - Will be filled in with the corresponding public key

Note: The edge-case private keys 1, n - 2, and n - 1 (where n is the curve order) are not
supported by the Co-Z Montgomery ladder path (used when both uECC_FIXED_BASE_COMB == 0 and
uECC_MULT_WINDOW == 0, i.e. uECC_OPTIMIZATION_LEVEL <= 2 by default) and will cause
uECC_compute_public_key() to fail (return 0). uECC_make_key() retries automatically if an
unsupported key is generated.

When uECC_CONSTANT_TIME is 0, an RNG must be set via uECC_set_rng() (returns 0 if unset).

Returns 1 if the key was computed successfully, 0 if an error occurred.
*/
int uECC_compute_public_key(const uint8_t *private_key, uint8_t *public_key, uECC_Curve curve);

#if uECC_SUPPORTS_ECDSA

/* uECC_sign() function.
Generate an ECDSA signature for a given hash value.

Usage: Compute a hash of the data you wish to sign (SHA-2 is recommended) and pass it in to
this function along with your private key.

Inputs:
    private_key  - Your private key. Must be a valid private key in [1, n - 1] (as produced by
                   uECC_make_key() or validated with uECC_compute_public_key()); out-of-range
                   private keys are not checked.
    message_hash - The hash of the message to sign.
    hash_size    - The size of message_hash in bytes.

Outputs:
    signature - Will be filled in with the signature value. Must be at least 2 * curve size long.
                For example, if the curve is secp256r1, signature must be 64 bytes long.
                For secp160r1 (161-bit curve order), signature is 40 bytes (20 bytes each for r
                and s; signatures with s >= 2^160 are retried). When interoperating with libraries
                that encode secp160r1 r and s as 21 bytes each (42 bytes total), prepend a 0x00
                byte to both r and s.

Returns 1 if the signature generated successfully, 0 if an error occurred.
*/
int uECC_sign(const uint8_t *private_key,
              const uint8_t *message_hash,
              unsigned hash_size,
              uint8_t *signature,
              uECC_Curve curve);

#if uECC_SUPPORT_RECOVER_PUBKEY
/* uECC_sign_recoverable() function.
Same as uECC_sign(), but also outputs the 2-bit ECDSA recovery ID (0..3) needed to recover
the signer's public key from (message_hash, signature, recovery_id):
    bit 0 (0x01) - parity of R.y (0 = even, 1 = odd)
    bit 1 (0x02) - 1 if R.x >= n (so r = R.x - n), 0 otherwise (always 0 for secp160r1)

Outputs:
    signature   - Will be filled in with the signature value (same format as uECC_sign()).
    recovery_id - If non-NULL, will be set to the recovery ID (0..3) on success.

Returns 1 if the signature generated successfully, 0 if an error occurred.
*/
int uECC_sign_recoverable(const uint8_t *private_key,
                          const uint8_t *message_hash,
                          unsigned hash_size,
                          uint8_t *signature,
                          uint8_t *recovery_id,
                          uECC_Curve curve);
#endif /* uECC_SUPPORT_RECOVER_PUBKEY */

#endif /* uECC_SUPPORTS_ECDSA */

/* uECC_HashContext structure.
This is used to pass in an arbitrary hash function to uECC_sign_deterministic().
The structure will be used for multiple hash computations; each time a new hash
is computed, init_hash() will be called, followed by one or more calls to
update_hash(), and finally a call to finish_hash() to produce the resulting hash.

The intention is that you will create a structure that includes uECC_HashContext
followed by any hash-specific data. For example:

typedef struct SHA256_HashContext {
    uECC_HashContext uECC;
    SHA256_CTX ctx;
} SHA256_HashContext;

void init_SHA256(const uECC_HashContext *base) {
    SHA256_HashContext *context = (SHA256_HashContext *)base;
    SHA256_Init(&context->ctx);
}

void update_SHA256(const uECC_HashContext *base,
                   const uint8_t *message,
                   unsigned message_size) {
    SHA256_HashContext *context = (SHA256_HashContext *)base;
    SHA256_Update(&context->ctx, message, message_size);
}

void finish_SHA256(const uECC_HashContext *base, uint8_t *hash_result) {
    SHA256_HashContext *context = (SHA256_HashContext *)base;
    SHA256_Final(hash_result, &context->ctx);
}

... when signing ...
{
    uint8_t tmp[32 + 32 + 64];
    SHA256_HashContext ctx = {{&init_SHA256, &update_SHA256, &finish_SHA256, 64, 32, tmp}};
    uECC_sign_deterministic(key, message_hash, sizeof(message_hash),
                            &ctx.uECC, signature, uECC_secp256r1());
}
*/
typedef struct uECC_HashContext {
    void (*init_hash)(const struct uECC_HashContext *context);
    void (*update_hash)(const struct uECC_HashContext *context,
                        const uint8_t *message,
                        unsigned message_size);
    void (*finish_hash)(const struct uECC_HashContext *context, uint8_t *hash_result);
    unsigned block_size; /* Hash function block size in bytes, eg 64 for SHA-256. */
    unsigned result_size; /* Hash function result size in bytes, eg 32 for SHA-256. */
    uint8_t *tmp; /* Must point to a buffer of at least (2 * result_size + block_size) bytes. */
} uECC_HashContext;

#if uECC_SUPPORTS_SHA256
#define uECC_SHA256_BLOCK_SIZE  64u
#define uECC_SHA256_RESULT_SIZE 32u
#define uECC_SHA256_TMP_SIZE    (2u * uECC_SHA256_RESULT_SIZE + uECC_SHA256_BLOCK_SIZE)

/* Internal SHA-256 state layout; do not access fields directly. */
typedef struct uECC_SHA256_State {
    uint32_t state[8];
    uint32_t blocks_lo;
    uint32_t blocks_hi;
    uint8_t buf[64];
    uint8_t buflen;
} uECC_SHA256_State;

typedef struct uECC_SHA256_HashContext {
    uECC_HashContext uECC;
    uECC_SHA256_State state_buf;
    uint8_t tmp[uECC_SHA256_TMP_SIZE];
} uECC_SHA256_HashContext;

/* Initialize a built-in SHA-256 uECC_HashContext (ready for uECC_sign_deterministic()
   or direct init_hash / update_hash / finish_hash calls).
   Note: stores an internal self-pointer (ctx->uECC.tmp = ctx->tmp); do not copy or
   move an initialized uECC_SHA256_HashContext by value without re-initializing it. */
void uECC_SHA256_HashContext_init(uECC_SHA256_HashContext *ctx);
#endif /* uECC_SUPPORTS_SHA256 */

#if uECC_SUPPORTS_SHA512
#define uECC_SHA512_BLOCK_SIZE  128u
#define uECC_SHA512_RESULT_SIZE 64u
#define uECC_SHA512_TMP_SIZE    (2u * uECC_SHA512_RESULT_SIZE + uECC_SHA512_BLOCK_SIZE)

/* Internal SHA-512 state layouts (matching uECC_SHA_COMPACT modes); do not access directly. */
typedef struct uECC_SHA512_State64 {
    uint64_t state[8];
    uint64_t total_bytes;
    uint8_t buf[128];
    uint8_t buflen;
} uECC_SHA512_State64;

typedef struct uECC_SHA512_State16 {
    uint16_t state[8][4];
    uint32_t blocks_lo;
    uint32_t blocks_hi;
    uint8_t buf[128];
    uint8_t buflen;
} uECC_SHA512_State16;

typedef struct uECC_SHA512_State8 {
    uint8_t state[8][8];
    uint32_t blocks_lo;
    uint32_t blocks_hi;
    uint8_t buf[128];
    uint8_t buflen;
} uECC_SHA512_State8;

typedef struct uECC_SHA512_HashContext {
    uECC_HashContext uECC;
    union {
        uECC_SHA512_State64 u64;
        uECC_SHA512_State16 u16;
        uECC_SHA512_State8 u8;
    } state_buf;
    uint8_t tmp[uECC_SHA512_TMP_SIZE];
} uECC_SHA512_HashContext;

/* Initialize a built-in SHA-512 uECC_HashContext (ready for uECC_sign_deterministic()
   or direct init_hash / update_hash / finish_hash calls).
   Note: stores an internal self-pointer (ctx->uECC.tmp = ctx->tmp); do not copy or
   move an initialized uECC_SHA512_HashContext by value without re-initializing it. */
void uECC_SHA512_HashContext_init(uECC_SHA512_HashContext *ctx);
#endif /* uECC_SUPPORTS_SHA512 */

#if uECC_SUPPORTS_ECDSA

/* uECC_sign_deterministic() function.
Generate an ECDSA signature for a given hash value, using a deterministic algorithm
(RFC 6979 by default; define uECC_RFC6979_CONFORMANT=0 to restore the legacy non-conformant
behavior). When uECC_CONSTANT_TIME is 0 (the default), an RNG must still be set via
uECC_set_rng() for side-channel blinding (returns 0 if unset). When uECC_CONSTANT_TIME is
nonzero, no RNG is required (if set, it still applies random blinding for DPA resistance).

Usage: Compute a hash of the data you wish to sign (SHA-2 is recommended) and pass it to
this function along with your private key and a hash context. Note that the message_hash
does not need to be computed with the same hash function used by hash_context.

Inputs:
    private_key  - Your private key. Must be a valid private key in [1, n - 1] (as produced by
                   uECC_make_key() or validated with uECC_compute_public_key()); out-of-range
                   private keys are not checked.
    message_hash - The hash of the message to sign.
    hash_size    - The size of message_hash in bytes.
    hash_context - A valid, non-NULL hash context with non-NULL init_hash, update_hash,
                   finish_hash, and tmp pointers, 0 < result_size <= block_size, and tmp
                   pointing to at least (2 * result_size + block_size) bytes (these fields
                   are not validated at runtime).

Outputs:
    signature - Will be filled in with the signature value.

Returns 1 if the signature generated successfully, 0 if an error occurred.
*/
int uECC_sign_deterministic(const uint8_t *private_key,
                            const uint8_t *message_hash,
                            unsigned hash_size,
                            const uECC_HashContext *hash_context,
                            uint8_t *signature,
                            uECC_Curve curve);

#if uECC_SUPPORT_RECOVER_PUBKEY
/* uECC_sign_deterministic_recoverable() function.
Same as uECC_sign_deterministic() (same private_key and hash_context preconditions),
but also outputs the 2-bit ECDSA recovery ID (0..3) (see uECC_sign_recoverable() for
bit definitions).

Outputs:
    signature   - Will be filled in with the signature value.
    recovery_id - If non-NULL, will be set to the recovery ID (0..3) on success.

Returns 1 if the signature generated successfully, 0 if an error occurred.
*/
int uECC_sign_deterministic_recoverable(const uint8_t *private_key,
                                        const uint8_t *message_hash,
                                        unsigned hash_size,
                                        const uECC_HashContext *hash_context,
                                        uint8_t *signature,
                                        uint8_t *recovery_id,
                                        uECC_Curve curve);
#endif /* uECC_SUPPORT_RECOVER_PUBKEY */

#if uECC_SUPPORT_NORMALIZE_SIGNATURE
/* uECC_normalize_signature() function.
Normalize an ECDSA signature to canonical low-S form (1 <= s <= floor(n / 2), as required
by BIP 62 / BIP 146 and Ethereum EIP-2). If s > floor(n / 2), s is replaced with (n - s)
and, if recovery_id is non-NULL, bit 0 of *recovery_id is flipped (*recovery_id ^= 1).
Pass the raw recovery_id (0..3) before adding any protocol offset (such as +27 or +31).

Inputs/Outputs:
    signature   - The signature to validate and normalize in place.
    recovery_id - Optional pointer to raw recovery ID (0..3); may be NULL.

Returns 1 if signature has valid r and s in [1, n - 1], 0 if invalid.
*/
int uECC_normalize_signature(uint8_t *signature,
                             uint8_t *recovery_id,
                             uECC_Curve curve);
#endif /* uECC_SUPPORT_NORMALIZE_SIGNATURE */

/* uECC_verify() function.
Verify an ECDSA signature. Validates both the signature (1 <= r, s < n) and public_key internally.

Usage: Compute the hash of the signed data using the same hash as the signer and
pass it to this function along with the signer's public key and the signature values (r and s).

Inputs:
    public_key   - The signer's public key.
    message_hash - The hash of the signed data.
    hash_size    - The size of message_hash in bytes.
    signature    - The signature value.

Returns 1 if the signature is valid, 0 if it is invalid.
*/
int uECC_verify(const uint8_t *public_key,
                const uint8_t *message_hash,
                unsigned hash_size,
                const uint8_t *signature,
                uECC_Curve curve);

#if uECC_SUPPORT_RECOVER_PUBKEY
/* uECC_recover_public_key() function.
Recover the signer's uncompressed public key from a message hash, ECDSA signature (r, s),
and 2-bit recovery ID (0..3) produced by uECC_sign_recoverable() or
uECC_sign_deterministic_recoverable() (and optionally normalized with
uECC_normalize_signature()).

Inputs:
    message_hash - The hash of the signed data.
    hash_size    - The size of message_hash in bytes.
    signature    - The signature value (r || s).
    recovery_id  - Raw recovery ID in the range 0..3.

Outputs:
    public_key   - Will be filled in with the recovered uncompressed public key
                   (2 * curve size bytes) on success.

Returns 1 if a valid public key was recovered, 0 if the inputs are invalid.
*/
int uECC_recover_public_key(const uint8_t *message_hash,
                            unsigned hash_size,
                            const uint8_t *signature,
                            uint8_t recovery_id,
                            uint8_t *public_key,
                            uECC_Curve curve);

/* uECC_verify_recoverable() function.
Verify an ECDSA recoverable signature (signature, recovery_id) against a known uncompressed
public key and message hash. Returns 1 if and only if uECC_recover_public_key() succeeds
and produces the exact same uncompressed public key bytes as public_key.
Validates recovery_id (0..3), signature (1 <= r, s < n), and public_key internally.

Inputs:
    public_key   - The signer's uncompressed public key (2 * curve size bytes).
    message_hash - The hash of the signed data.
    hash_size    - The size of message_hash in bytes.
    signature    - The signature value (r || s).
    recovery_id  - Raw recovery ID in the range 0..3.

Returns 1 if the recoverable signature is valid for public_key, 0 otherwise.
*/
int uECC_verify_recoverable(const uint8_t *public_key,
                            const uint8_t *message_hash,
                            unsigned hash_size,
                            const uint8_t *signature,
                            uint8_t recovery_id,
                            uECC_Curve curve);
#endif /* uECC_SUPPORT_RECOVER_PUBKEY */

#if uECC_SUPPORTS_SHA256
/* uECC_sign_sha256() function.
Hash a raw message with SHA-256 and generate a deterministic ECDSA signature using
uECC_sign_deterministic() (RFC 6979 by default) and the built-in SHA-256 hash context.
You do not need to set up a uECC_HashContext before calling this function. When
uECC_CONSTANT_TIME is 0 (the default), an RNG must still be set via uECC_set_rng() for
side-channel blinding (returns 0 if unset); when uECC_CONSTANT_TIME is nonzero, no RNG is
required (if set, it still applies random blinding for DPA resistance).

Inputs:
    private_key  - Your private key in [1, n - 1] (standard big-endian format
                   matching curve; out-of-range private keys are not checked).
    message      - Raw message bytes to hash and sign (may be NULL if message_size is 0).
    message_size - Length of message in bytes.

Outputs:
    signature    - Will be filled in with the signature value (2 * curve size bytes).

Returns 1 if the signature generated successfully, 0 if an error occurred.
*/
int uECC_sign_sha256(const uint8_t *private_key,
                     const uint8_t *message,
                     size_t message_size,
                     uint8_t *signature,
                     uECC_Curve curve);

/* uECC_verify_sha256() function.
Hash a raw message with SHA-256 and verify an ECDSA signature against it.
Validates both the signature (1 <= r, s < n) and public_key internally.

Inputs:
    public_key   - The signer's public key.
    message      - Raw message bytes (may be NULL if message_size is 0).
    message_size - Length of message in bytes.
    signature    - The signature value.

Returns 1 if the signature is valid, 0 if it is invalid.
*/
int uECC_verify_sha256(const uint8_t *public_key,
                       const uint8_t *message,
                       size_t message_size,
                       const uint8_t *signature,
                       uECC_Curve curve);

#if uECC_SUPPORT_RECOVER_PUBKEY
/* uECC_sign_recoverable_sha256() function.
Same as uECC_sign_sha256(), but also outputs the 2-bit ECDSA recovery ID (0..3)
(see uECC_sign_recoverable() for bit definitions).
*/
int uECC_sign_recoverable_sha256(const uint8_t *private_key,
                                 const uint8_t *message,
                                 size_t message_size,
                                 uint8_t *signature,
                                 uint8_t *recovery_id,
                                 uECC_Curve curve);

/* uECC_recover_public_key_sha256() function.
Hash a raw message with SHA-256 and recover the signer's uncompressed public key
from (signature, recovery_id) (see uECC_recover_public_key()).
*/
int uECC_recover_public_key_sha256(const uint8_t *message,
                                   size_t message_size,
                                   const uint8_t *signature,
                                   uint8_t recovery_id,
                                   uint8_t *public_key,
                                   uECC_Curve curve);

/* uECC_verify_recoverable_sha256() function.
Hash a raw message with SHA-256 and verify a recoverable ECDSA signature (signature,
recovery_id) against public_key (see uECC_verify_recoverable()).
*/
int uECC_verify_recoverable_sha256(const uint8_t *public_key,
                                   const uint8_t *message,
                                   size_t message_size,
                                   const uint8_t *signature,
                                   uint8_t recovery_id,
                                   uECC_Curve curve);
#endif /* uECC_SUPPORT_RECOVER_PUBKEY */
#endif /* uECC_SUPPORTS_SHA256 */

#if uECC_SUPPORTS_SHA512
/* uECC_sign_sha512() function.
Hash a raw message with SHA-512 and generate a deterministic ECDSA signature using
uECC_sign_deterministic() (RFC 6979 by default) and the built-in SHA-512 hash context.
You do not need to set up a uECC_HashContext before calling this function. When
uECC_CONSTANT_TIME is 0 (the default), an RNG must still be set via uECC_set_rng() for
side-channel blinding (returns 0 if unset); when uECC_CONSTANT_TIME is nonzero, no RNG is
required (if set, it still applies random blinding for DPA resistance).

Inputs:
    private_key  - Your private key in [1, n - 1] (standard big-endian format
                   matching curve; out-of-range private keys are not checked).
    message      - Raw message bytes to hash and sign (may be NULL if message_size is 0).
    message_size - Length of message in bytes.

Outputs:
    signature    - Will be filled in with the signature value (2 * curve size bytes).

Returns 1 if the signature generated successfully, 0 if an error occurred.
*/
int uECC_sign_sha512(const uint8_t *private_key,
                     const uint8_t *message,
                     size_t message_size,
                     uint8_t *signature,
                     uECC_Curve curve);

/* uECC_verify_sha512() function.
Hash a raw message with SHA-512 and verify an ECDSA signature against it.
Validates both the signature (1 <= r, s < n) and public_key internally.

Inputs:
    public_key   - The signer's public key.
    message      - Raw message bytes (may be NULL if message_size is 0).
    message_size - Length of message in bytes.
    signature    - The signature value.

Returns 1 if the signature is valid, 0 if it is invalid.
*/
int uECC_verify_sha512(const uint8_t *public_key,
                       const uint8_t *message,
                       size_t message_size,
                       const uint8_t *signature,
                       uECC_Curve curve);

#if uECC_SUPPORT_RECOVER_PUBKEY
/* uECC_sign_recoverable_sha512() function.
Same as uECC_sign_sha512(), but also outputs the 2-bit ECDSA recovery ID (0..3)
(see uECC_sign_recoverable() for bit definitions).
*/
int uECC_sign_recoverable_sha512(const uint8_t *private_key,
                                 const uint8_t *message,
                                 size_t message_size,
                                 uint8_t *signature,
                                 uint8_t *recovery_id,
                                 uECC_Curve curve);

/* uECC_recover_public_key_sha512() function.
Hash a raw message with SHA-512 and recover the signer's uncompressed public key
from (signature, recovery_id) (see uECC_recover_public_key()).
*/
int uECC_recover_public_key_sha512(const uint8_t *message,
                                   size_t message_size,
                                   const uint8_t *signature,
                                   uint8_t recovery_id,
                                   uint8_t *public_key,
                                   uECC_Curve curve);

/* uECC_verify_recoverable_sha512() function.
Hash a raw message with SHA-512 and verify a recoverable ECDSA signature (signature,
recovery_id) against public_key (see uECC_verify_recoverable()).
*/
int uECC_verify_recoverable_sha512(const uint8_t *public_key,
                                   const uint8_t *message,
                                   size_t message_size,
                                   const uint8_t *signature,
                                   uint8_t recovery_id,
                                   uECC_Curve curve);
#endif /* uECC_SUPPORT_RECOVER_PUBKEY */
#endif /* uECC_SUPPORTS_SHA512 */

#endif /* uECC_SUPPORTS_ECDSA */

#if uECC_SUPPORTS_x25519
/* ---- X25519 (Curve25519 Diffie-Hellman, RFC 7748) ----
All X25519 private keys, public keys, and shared secrets are 32 bytes in RFC 7748
little-endian format. Private key
clamping is applied internally per RFC 7748 Section 5 without modifying the input buffer.
*/

/* uECC_x25519_public_key() function.
Compute the 32-byte X25519 public key corresponding to a 32-byte private key
(X25519(private_key, 9)). Always succeeds for any 32-byte private_key.

Inputs:
    private_key - 32-byte private key (clamped internally per RFC 7748).

Outputs:
    public_key  - Will be filled in with the 32-byte X25519 public key.
*/
void uECC_x25519_public_key(const uint8_t *private_key, uint8_t *public_key);

/* uECC_x25519_make_key() function.
Generate a random 32-byte X25519 private key (using the RNG set via uECC_set_rng())
and compute its corresponding 32-byte public key.

Outputs:
    public_key  - Will be filled in with the 32-byte public key.
    private_key - Will be filled in with 32 random bytes.

Returns 1 if the key pair was generated successfully, 0 if no RNG is set, if the RNG fails,
or if the RNG outputs all-zero bytes.
*/
int uECC_x25519_make_key(uint8_t *public_key, uint8_t *private_key);

/* uECC_x25519_shared_secret() function.
Compute the 32-byte X25519 shared secret X25519(private_key, public_key) per RFC 7748.
Bit 255 of public_key is masked and non-canonical u-coordinates (>= 2^255 - 19) are
reduced modulo 2^255 - 19.

Inputs:
    public_key  - The remote party's 32-byte X25519 public key.
    private_key - Your 32-byte X25519 private key (clamped internally).

Outputs:
    secret      - Will be filled in with the 32-byte shared secret.
                  Note: It is recommended to hash this value before using it as a key.

Returns 1 if the shared secret is nonzero, 0 if the result is the all-zero value
(RFC 7748 Section 6.1 check for low-order / non-contributory public keys).
*/
int uECC_x25519_shared_secret(const uint8_t *public_key,
                              const uint8_t *private_key,
                              uint8_t *secret);
#endif /* uECC_SUPPORTS_x25519 */

#if uECC_SUPPORTS_ed25519
/* ---- Ed25519 (Curve25519 EdDSA Signatures, RFC 8032) ----
All Ed25519 private keys (seeds) and public keys are 32 bytes and all signatures are 64 bytes
in RFC 8032 little-endian format.
*/

#if !uECC_ED25519_BUILTIN_SHA512
/* External SHA-512 hooks required when uECC_ED25519_BUILTIN_SHA512 is 0.
   ctx points to a uint64_t-aligned buffer of at least uECC_SHA512_CTX_SIZE bytes.
   uECC_sha512_update() is only called with data_size > 0. */
void uECC_sha512_init(void *ctx);
void uECC_sha512_update(void *ctx, const uint8_t *data, size_t data_size);
void uECC_sha512_final(void *ctx, uint8_t digest[64]);
#endif /* !uECC_ED25519_BUILTIN_SHA512 */

/* uECC_ed25519_public_key() function.
Compute the 32-byte Ed25519 public key corresponding to a 32-byte private key seed per
RFC 8032 Section 5.1.5.

Inputs:
    private_key - 32-byte private key seed.

Outputs:
    public_key  - Will be filled in with the 32-byte Ed25519 public key.
*/
void uECC_ed25519_public_key(const uint8_t *private_key, uint8_t *public_key);

/* uECC_ed25519_make_key() function.
Generate a random 32-byte Ed25519 private key seed (using the RNG set via uECC_set_rng())
and compute its corresponding 32-byte public key.

Outputs:
    public_key  - Will be filled in with the 32-byte public key.
    private_key - Will be filled in with 32 random seed bytes.

Returns 1 if the key pair was generated successfully, 0 if no RNG is set, if the RNG fails,
or if the RNG outputs all-zero bytes.
*/
int uECC_ed25519_make_key(uint8_t *public_key, uint8_t *private_key);

/* uECC_ed25519_valid_public_key() function.
Validate that public_key is a canonical RFC 8032 Section 5.1.3 encoding of a non-small-order
point on Ed25519 (y < 2^255 - 19, valid x-coordinate on curve, non-canonical negative zero
rejected, and [8]A != O — rejecting all 8 small-order torsion points).
Note: For strict prime-order subgroup validation (also rejecting mixed-order points via [L]A == O),
see uECC_ed25519_public_key_to_x25519().

Inputs:
    public_key - 32-byte encoded Ed25519 public key.

Returns 1 if valid, 0 if invalid.
*/
int uECC_ed25519_valid_public_key(const uint8_t *public_key);

/* uECC_ed25519_sign() function.
Sign a message using PureEdDSA (Ed25519, RFC 8032 Section 5.1.6).
Derives the public key internally from private_key (immune to key-mismatch attacks).

Inputs:
    private_key  - 32-byte private key seed.
    message      - Message bytes to sign (may be NULL if message_size == 0).
    message_size - Length of message in bytes.

Outputs:
    signature    - Will be filled in with the 64-byte signature (R || S).
*/
void uECC_ed25519_sign(const uint8_t *private_key,
                       const uint8_t *message,
                       size_t message_size,
                       uint8_t *signature);

/* uECC_ed25519_sign_with_public_key() function.
Same as uECC_ed25519_sign(), but accepts the pre-derived 32-byte public_key to avoid
recomputing [a]B (~2x faster signing).

SECURITY WARNING: public_key MUST be the exact public key derived from private_key (e.g. via
uECC_ed25519_make_key() or uECC_ed25519_public_key()) and MUST NEVER come from untrusted
input. Because the Ed25519 nonce r does not depend on public_key while the challenge k does,
signing the same message with private_key and two different public_key values (even once)
lets an attacker immediately recover the private signing scalar a = (S - S') / (k - k') mod L
— a full, permanent private-key compromise (allowing arbitrary signature forgery and, if
converted, X25519 key recovery). Prefer uECC_ed25519_sign() unless private_key and public_key
are tightly bound in trusted storage.
*/
void uECC_ed25519_sign_with_public_key(const uint8_t *private_key,
                                       const uint8_t *public_key,
                                       const uint8_t *message,
                                       size_t message_size,
                                       uint8_t *signature);

/* uECC_ed25519_verify() function.
Verify a PureEdDSA (Ed25519, RFC 8032 Section 5.1.7) 64-byte signature.
Enforces S < L, canonical A encoding, canonical R encoding, and rejects small-order
torsion keys ([8]A == O) and small-order commitments ([8]R == O).

Note: Uses cofactorless verification (encode([S]B - [k]A) == R, matching libsodium,
BoringSSL, OpenSSL, and Go crypto/ed25519). All honestly generated RFC 8032 signatures
verify identically, but adversarially crafted mixed-order (A, R) inputs that satisfy
cofactored RFC 8032 / batch verification ([8][S]B == [8]R + [8][k]A) without satisfying
[S]B == R + [k]A are rejected. Do not mix cofactorless and cofactored/batch verifiers
in consensus-critical protocols without accounting for this distinction.

Inputs:
    public_key   - Signer's 32-byte Ed25519 public key.
    message      - Signed message bytes (may be NULL if message_size == 0).
    message_size - Length of message in bytes.
    signature    - 64-byte signature (R || S).

Returns 1 if the signature is valid, 0 if invalid.
*/
int uECC_ed25519_verify(const uint8_t *public_key,
                        const uint8_t *message,
                        size_t message_size,
                        const uint8_t *signature);

#if uECC_SUPPORT_ED25519_CONTEXT
/* RFC 8032 Section 5.1 Ed25519ctx (domain-separated context, up to 255 bytes).
   uECC_ed25519ctx_sign() derives public_key internally from private_key (immune to key-mismatch
   attacks). context may be NULL when context_size == 0. */
void uECC_ed25519ctx_sign(const uint8_t *private_key,
                          const uint8_t *message,
                          size_t message_size,
                          const uint8_t *context,
                          uint8_t context_size,
                          uint8_t *signature);

/* Same as uECC_ed25519ctx_sign(), but accepts the pre-derived 32-byte public_key (~2x faster;
   public_key may also be NULL to derive it internally).
   SECURITY WARNING: If non-NULL, public_key MUST be the exact public key derived from
   private_key; signing the same message with a mismatched public_key leaks the private scalar
   (see SECURITY WARNING on uECC_ed25519_sign_with_public_key()). */
void uECC_ed25519ctx_sign_with_public_key(const uint8_t *private_key,
                                          const uint8_t *public_key,
                                          const uint8_t *message,
                                          size_t message_size,
                                          const uint8_t *context,
                                          uint8_t context_size,
                                          uint8_t *signature);

/* Same cofactorless verification semantics as uECC_ed25519_verify(). */
int uECC_ed25519ctx_verify(const uint8_t *public_key,
                           const uint8_t *message,
                           size_t message_size,
                           const uint8_t *context,
                           uint8_t context_size,
                           const uint8_t *signature);

/* RFC 8032 Section 5.1 Ed25519ph (prehashed: message_hash must be 64-byte SHA-512(message)).
   Intended for streaming / large messages on RAM-constrained devices.
   uECC_ed25519ph_sign() derives public_key internally from private_key (immune to key-mismatch
   attacks). context may be NULL when context_size == 0. */
void uECC_ed25519ph_sign(const uint8_t *private_key,
                         const uint8_t *message_hash,
                         const uint8_t *context,
                         uint8_t context_size,
                         uint8_t *signature);

/* Same as uECC_ed25519ph_sign(), but accepts the pre-derived 32-byte public_key (~2x faster;
   public_key may also be NULL to derive it internally).
   SECURITY WARNING: If non-NULL, public_key MUST be the exact public key derived from
   private_key; signing the same message with a mismatched public_key leaks the private scalar
   (see SECURITY WARNING on uECC_ed25519_sign_with_public_key()). */
void uECC_ed25519ph_sign_with_public_key(const uint8_t *private_key,
                                         const uint8_t *public_key,
                                         const uint8_t *message_hash,
                                         const uint8_t *context,
                                         uint8_t context_size,
                                         uint8_t *signature);

/* Same cofactorless verification semantics as uECC_ed25519_verify(). */
int uECC_ed25519ph_verify(const uint8_t *public_key,
                          const uint8_t *message_hash,
                          const uint8_t *context,
                          uint8_t context_size,
                          const uint8_t *signature);
#endif /* uECC_SUPPORT_ED25519_CONTEXT */

#if uECC_SUPPORTS_x25519
/* ---- Ed25519 -> X25519 Key Conversion (RFC 7748 Section 4.1) ---- */

/* Convert a 32-byte Ed25519 private key seed to its corresponding clamped 32-byte X25519
   private key (clamp(SHA-512(ed25519_private_key)[0..31])). */
void uECC_ed25519_private_key_to_x25519(const uint8_t *ed25519_private_key,
                                        uint8_t *x25519_private_key);

/* Convert a 32-byte Ed25519 public key to its corresponding 32-byte X25519 public key
   using u = (1 + y) / (1 - y) mod (2^255 - 19).
   Validates canonical Ed25519 point encoding AND strictly checks prime-order subgroup
   membership (rejects all small-order and mixed-order torsion points).

Returns 1 on success, 0 if ed25519_public_key is invalid or has a torsion component. */
int uECC_ed25519_public_key_to_x25519(const uint8_t *ed25519_public_key,
                                      uint8_t *x25519_public_key);
#endif /* uECC_SUPPORTS_x25519 */
#endif /* uECC_SUPPORTS_ed25519 */

#ifdef __cplusplus
} /* end of extern "C" */
#endif

#endif /* _UECC_H_ */
