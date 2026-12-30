micro-ecc
==========

A small and fast ECDH and ECDSA implementation for 8-bit, 16-bit, 32-bit, and 64-bit processors.

The static version of micro-ecc (ie, where the curve was selected at compile-time) can be found in the "static" branch.

Features
--------

 * Side-channel hardened: constant-time scalar multiplication with mandatory RNG blinding by default (`uECC_CONSTANT_TIME=0`), or full constant-time execution without RNG blinding dependence when built with `-DuECC_CONSTANT_TIME=1` (see Compilation Notes).
 * Written in C, with optional inline assembly for AVR, ARM (including ARM NEON), Thumb, ARM64 (AArch64), MSP430, MIPS (including PIC32M), PIC18, 16-bit PIC (PIC24 and dsPIC), dsPIC33A, RISC-V (RV32I/RV32E/RV32IM and RV64I/RV64IM, plus Zba/Zbb and RVV), and x86-64 (baseline, BMI2/ADX, AVX-512 IFMA, AVX2/SHA-NI with runtime CPUID dispatch) platforms.
 * Supports 8, 16, 32, and 64-bit architectures.
 * Small code size.
 * No dynamic memory allocation.
 * Support for 8 short Weierstrass curves: secp160r1, secp192r1, secp224r1, secp256r1, secp256k1, plus opt-in secp384r1, brainpoolP256r1, and brainpoolP384r1 (RFC 5639), plus opt-in **X25519** (Curve25519 ECDH, RFC 7748) and **Ed25519** (Edwards-curve signatures, RFC 8032, with built-in or pluggable SHA-512, optional `Ed25519ctx`/`Ed25519ph`, and RFC 7748 Ed25519→X25519 key conversion when both are enabled) — opt-in curves are disabled by default; enable with `-DuECC_SUPPORTS_<curve>=1` (e.g. `-DuECC_SUPPORTS_x25519=1`, `-DuECC_SUPPORTS_ed25519=1`) or CMake (`-DUECC_SUPPORTS_SECP384R1=ON`, `-DUECC_SUPPORTS_BRAINPOOLP256R1=ON`, `-DUECC_SUPPORTS_BRAINPOOLP384R1=ON`, `-DUECC_SUPPORTS_X25519=ON`, `-DUECC_SUPPORTS_ED25519=ON`). X25519 and Ed25519 can also be built standalone with all Weierstrass curves set to `0`.
 * BSD 2-clause license.

Usage Notes
-----------
### Point Representation ###
Compressed points are represented in the standard format as defined in http://www.secg.org/sec1-v2.pdf (`curve_size + 1` bytes starting with `0x02` or `0x03`); uncompressed points are represented in standard format, but without the `0x04` prefix. All functions except `uECC_decompress()` only accept uncompressed points, and `uECC_decompress()` only accepts compressed points (validating the `0x02`/`0x03` prefix, `x < p`, and curve membership, returning `1` on success or zeroing `public_key` and returning `0` on failure); use `uECC_compress()` and `uECC_decompress()` to convert between compressed and uncompressed point representations. `uECC_shared_secret()` and `uECC_verify*()` also validate uncompressed public keys internally (and `uECC_shared_secret()` zeroes `secret` on error). For Ed25519, `uECC_ed25519_valid_public_key()` and `uECC_ed25519*_verify()` reject small-order torsion keys (`[8]A == O`, and `[8]R == O` on commitments in verification); `uECC_ed25519_public_key_to_x25519()` additionally enforces strict prime-order subgroup membership (`order(A) == L`, rejecting mixed-order points as well).

Private keys are represented in the standard format (`ceil(num_n_bits / 8)` bytes: 21 bytes for `secp160r1`, matching curve size for all other curves). Note that `secp160r1` ECDSA signatures are 40 bytes (`20` bytes each for `r` and `s`, retrying if `s >= 2^160`; prepend a `0x00` byte to each component when interoperating with 42-byte `ceil(161/8)` libraries).

Optional ECDSA recoverable signing, public key recovery, and recoverable verification (`uECC_sign_recoverable()`, `uECC_sign_deterministic_recoverable()`, `uECC_recover_public_key()`, and `uECC_verify_recoverable()`) and low-S signature canonicalization (`uECC_normalize_signature()`) can be enabled independently with `-DuECC_SUPPORT_RECOVER_PUBKEY=1` / `-DuECC_SUPPORT_NORMALIZE_SIGNATURE=1` (or CMake `-DUECC_SUPPORT_RECOVER_PUBKEY=ON` / `-DUECC_SUPPORT_NORMALIZE_SIGNATURE=ON`). Set `-DuECC_SUPPORTS_ECDSA=0` (CMake `-DUECC_SUPPORTS_ECDSA=OFF`) to exclude all ECDSA functions and ECDSA curve-table ROM when only ECDH is needed.

Optional built-in SHA-256 and SHA-512 support can be enabled with `-DuECC_SUPPORTS_SHA256=1` and `-DuECC_SUPPORTS_SHA512=1` (or CMake `-DUECC_SUPPORTS_SHA256=ON` / `-DUECC_SUPPORTS_SHA512=ON`; shares the internal SHA-512 core when `uECC_SUPPORTS_ed25519=1` is also enabled). Each provides a `uECC_HashContext` adapter (`uECC_SHA256_HashContext_init()` / `uECC_SHA512_HashContext_init()`) for `uECC_sign_deterministic()` or general hashing, plus raw-message deterministic ECDSA helpers (`uECC_sign_sha256()`, `uECC_verify_sha256()`, `uECC_sign_sha512()`, `uECC_verify_sha512()`, and `uECC_sign_recoverable_sha*()` / `uECC_recover_public_key_sha*()` / `uECC_verify_recoverable_sha*()` when `uECC_SUPPORT_RECOVER_PUBKEY=1`) that hash the message internally without setting up a hash context. Both are disabled by default (`0 B` overhead). Low-level point arithmetic (`uECC_point_add()` and `uECC_point_mult()`) is exposed in `uECC_vli.h` when `-DuECC_ENABLE_VLI_API=1`; note that `uECC_point_mult()` treats its input `point` as public (only `scalar` is treated as secret, matching `uECC_shared_secret()`).

The edge-case scalars / private keys `1`, `n - 2`, and `n - 1` (where `n` is the curve order) are not supported by the Co-Z Montgomery ladder path and will cause `uECC_compute_public_key()`, `uECC_shared_secret()`, or `uECC_point_mult()` to fail depending on the optimization level and algorithm selected (specifically when both `uECC_FIXED_BASE_COMB == 0` and `uECC_MULT_WINDOW == 0` for `uECC_compute_public_key()`, or when `uECC_MULT_WINDOW == 0` for `uECC_shared_secret()` and `uECC_point_mult()`). `uECC_make_key()` and `uECC_sign()` retry automatically if an unsupported scalar is generated.

### Using the Code ###

You can integrate micro-ecc in whichever way best fits your build system:

* **Direct source inclusion:** Copy (or submodule/symlink) the micro-ecc files into your project, compile `uECC.c`, and `#include "uECC.h"`.
* **CMake:** Add the repository via `add_subdirectory()` or `FetchContent` and link against `micro-ecc::micro-ecc`. Compile-time options are exposed as CMake cache variables (e.g. `UECC_OPTIMIZATION_LEVEL`, `UECC_CONSTANT_TIME`, `UECC_CACHE_SAFE`, `UECC_SUPPORTS_SECP256R1`, `UECC_EXTRA_DEFINES`):
  ```
  cmake -B build -DUECC_OPTIMIZATION_LEVEL=3 -DUECC_CONSTANT_TIME=ON
  cmake --build build
  ctest --test-dir build --output-on-failure
  ```
* **Make:** Build `build/libuECC.a` or run the standalone C tests directly:
  ```
  make                                           # builds build/libuECC.a
  make test                                      # builds & runs standalone C tests
  make CC=arm-none-eabi-gcc AR=arm-none-eabi-ar \
       CFLAGS="-mcpu=cortex-m4 -mthumb -Os" UECC_OPTIMIZATION_LEVEL=3
  ```
* **Arduino:** Use the Library Manager to download micro-ecc (**Sketch**=>**Include Library**=>**Manage Libraries**), then include it via **Sketch**=>**Import Library**.

See `uECC.h` for API documentation, [OPTIMIZATION.md](OPTIMIZATION.md) for full per-architecture benchmarks and fine-grained tuning flags, and [test/README.md](test/README.md) for the cross-architecture verification scripts, benchmarks, and simulators.

### Optimization Levels ###

Set `-DuECC_OPTIMIZATION_LEVEL=<0..6>` (default **`2`**) to trade Flash/ROM size — and stack/RAM at levels 4–6 — for speed. Levels `1` through `6` monotonically increase code size and overall speed on every supported architecture, and automatically specialize when a single Weierstrass curve is enabled (using direct curve dispatch and compile-time curve dimensions, while keeping the `uECC.h` API unchanged).

 * **0 — Minimal pure C:** Smallest portable code, no assembly or fast curve reductions. Very slow; only intended for extreme Flash constraints or debugging (not supported with `uECC_CONSTANT_TIME=1`).
 * **1 — Smallest practical build (lowest RAM):** Enables compact looped assembly, unified Montgomery reduction / point bytecode VM where beneficial, and zero lookup tables.
 * **2 — Default *(recommended starting point, low RAM)*:** Best size-to-speed sweet spot. Enables fast core assembly with zero precomputed point tables and low peak RAM.
 * **3 — Fast key generation & signing (low RAM):** Adds a compact precomputed generator table across all architectures, roughly doubling to tripling key generation and signing speed with minimal extra RAM.
 * **4 — Balanced mid-high speed (low-to-medium RAM):** Expands the generator table and enables faster modular inversion / unrolled field arithmetic (plus register-resident P-256 point asm and runtime CPUID dispatch on x86-64).
 * **5 — High speed (medium RAM):** Larger generator table and fast low-stack signature verification (plus unrolled multiplication for multi-curve 8/16-bit builds).
 * **6 — Maximum speed (higher RAM):** Adds windowed ECDH acceleration, full unrolled squaring, the largest default generator table in single-curve builds, desktop 0-doubling tables + AVX-512 IFMA on x86-64 (and 0-doubling tables on ARM64), and automatic GLV acceleration for `secp256k1` (single-curve on all targets, plus multi-curve on x86-64/ARM64).

#### Size & Speed Overview — Single Curve (`secp256r1`) ####

Code size (`KB`, with `%` growth relative to **L1**) and overall speedup (geometric mean across ECDH, KeyGen, Sign, and Verify relative to **L1**), measured with `uECC_CONSTANT_TIME=0`. On x86-64, portable `gcc -O2` builds enable runtime CPUID dispatch (`BMI2+ADX`, `AVX-512 IFMA`, `SHA-NI`) from **L4** upward (timed on an Ice Lake Xeon). See [OPTIMIZATION.md](OPTIMIZATION.md) for raw cycle/instruction counts, per-operation timings, `L0` baselines, and static x86-64 ISA variants.

| Architecture | L1 (Baseline) | L2 *(default)* | L3 | L4 | L5 | L6 *(max)* | Peak RAM (L1 -> L6) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **ARM Cortex-M4** | 5.4 KB<br>(912 B RAM) | 6.6 KB (`+23%`)<br>**7.7x** faster | 8.2 KB (`+51%`)<br>**10.1x** faster | 10.3 KB (`+90%`)<br>**13.7x** faster | 11.8 KB (`+118%`)<br>**15.2x** faster | 14.5 KB (`+168%`)<br>**16.1x** faster | 912 -> 1,384 B |
| **ARM Cortex-M3** | 5.4 KB<br>(912 B RAM) | 7.3 KB (`+34%`)<br>**4.8x** faster | 8.8 KB (`+62%`)<br>**6.7x** faster | 11.2 KB (`+107%`)<br>**9.1x** faster | 12.8 KB (`+135%`)<br>**10.2x** faster | 15.1 KB (`+178%`)<br>**10.8x** faster | 912 -> 1,380 B |
| **ARM Cortex-M0+** | 5.4 KB<br>(924 B RAM) | 5.9 KB (`+10%`)<br>**1.9x** faster | 9.4 KB (`+73%`)<br>**5.2x** faster | 10.5 KB (`+95%`)<br>**6.1x** faster | 11.8 KB (`+117%`)<br>**6.7x** faster | 14.5 KB (`+168%`)<br>**7.5x** faster | 924 -> 1,504 B |
| **AVR (ATmega2560)** | 10.5 KB<br>(855 B RAM) | 12.2 KB (`+17%`)<br>**1.4x** faster | 15.1 KB (`+44%`)<br>**2.1x** faster | 18.5 KB (`+76%`)<br>**4.4x** faster | 23.2 KB (`+121%`)<br>**5.7x** faster | 30.6 KB (`+192%`)<br>**7.0x** faster | 855 -> 1,180 B |
| **MSP430 (MPY32)** | 7.1 KB<br>(634 B RAM) | 8.5 KB (`+20%`)<br>**2.6x** faster | 11.2 KB (`+58%`)<br>**4.1x** faster | 13.7 KB (`+93%`)<br>**5.2x** faster | 16.5 KB (`+134%`)<br>**5.9x** faster | 20.0 KB (`+183%`)<br>**6.4x** faster | 634 -> 922 B |
| **MSP430 (SW mult)** | 7.4 KB<br>(630 B RAM) | 8.6 KB (`+17%`)<br>**1.4x** faster | 10.9 KB (`+47%`)<br>**2.3x** faster | 13.8 KB (`+87%`)<br>**3.9x** faster | 17.2 KB (`+132%`)<br>**4.7x** faster | 19.3 KB (`+161%`)<br>**5.1x** faster | 630 -> 1,332 B |
| **PIC18 (XC8)** | 14.4 KB<br>(1,260 B RAM) | 16.9 KB (`+18%`)<br>**2.1x** faster | 20.0 KB (`+39%`)<br>**3.2x** faster | 23.9 KB (`+65%`)<br>**3.9x** faster | 27.3 KB (`+90%`)<br>**6.3x** faster | 33.7 KB (`+134%`)<br>**8.0x** faster | 1,260 -> 1,797 B |
| **16-bit PIC (PIC24/dsPIC)** | 10.3 KB<br>(998 B RAM) | 11.8 KB (`+15%`)<br>**1.9x** faster | 13.8 KB (`+34%`)<br>**2.7x** faster | 15.6 KB (`+52%`)<br>**4.9x** faster | 21.9 KB (`+113%`)<br>**6.2x** faster | 27.8 KB (`+171%`)<br>**7.2x** faster | 998 -> 1,360 B |
| **dsPIC33A (XC-DSC)** | 12.8 KB<br>(1,072 B RAM) | 14.8 KB (`+16%`)<br>**1.3x** faster | 17.2 KB (`+35%`)<br>**1.9x** faster | 20.0 KB (`+57%`)<br>**2.2x** faster | 22.4 KB (`+75%`)<br>**2.6x** faster | 25.9 KB (`+103%`)<br>**3.0x** faster | 1,072 -> 1,316 B |
| **MIPS32 (PIC32, XC32)** | 15.3 KB<br>(816 B RAM) | 18.9 KB (`+23%`)<br>**1.8x** faster | 23.3 KB (`+52%`)<br>**3.0x** faster | 26.0 KB (`+70%`)<br>**3.9x** faster | 29.7 KB (`+94%`)<br>**4.3x** faster | 32.0 KB (`+109%`)<br>**4.6x** faster | 816 -> 1,072 B |
| **RISC-V (RV32IMAC)** | 7.9 KB<br>(916 B RAM) | 10.6 KB (`+34%`)<br>**2.6x** faster | 12.3 KB (`+56%`)<br>**3.7x** faster | 15.6 KB (`+98%`)<br>**4.8x** faster | 16.8 KB (`+113%`)<br>**5.3x** faster | 20.7 KB (`+162%`)<br>**5.7x** faster | 916 -> 1,412 B |
| **RISC-V (RV64IMAC)** | 7.9 KB<br>(928 B RAM) | 10.7 KB (`+34%`)<br>**2.4x** faster | 12.4 KB (`+57%`)<br>**3.2x** faster | 15.8 KB (`+100%`)<br>**4.4x** faster | 17.0 KB (`+115%`)<br>**4.8x** faster | 19.3 KB (`+144%`)<br>**5.1x** faster | 928 -> 1,480 B |
| **ARM64 (AArch64)** | 16.0 KB<br>(968 B RAM) | 22.4 KB (`+40%`)<br>**1.3x** faster | 25.2 KB (`+58%`)<br>**2.0x** faster | 27.0 KB (`+68%`)<br>**2.2x** faster | 33.5 KB (`+109%`)<br>**2.6x** faster | 173.8 KB (`+987%`)<br>**3.0x** faster | 968 -> 1,712 B |
| **x86-64 (`gcc -O2`)** | 17.5 KB<br>(896 B RAM) | 22.7 KB (`+30%`)<br>**1.2x** faster | 31.3 KB (`+78%`)<br>**2.3x** faster | 37.7 KB (`+115%`)<br>**3.1x** faster | 44.3 KB (`+153%`)<br>**3.5x** faster | 209.8 KB (`+1097%`)<br>**4.1x** faster | 896 -> 10,204 B |

<details>
<summary>All 5 Curves Enabled (<code>secp160r1</code>, <code>secp192r1</code>, <code>secp224r1</code>, <code>secp256r1</code>, <code>secp256k1</code>) — Size &amp; Speed vs. L1</summary>

| Architecture | L1 (Baseline) | L2 *(default)* | L3 | L4 | L5 | L6 *(max)* | Peak RAM (L1 -> L6) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **ARM Cortex-M4** | 7.9 KB | 12.0 KB (`+52%`)<br>**7.8x** | 15.5 KB (`+96%`)<br>**10.2x** | 20.2 KB (`+157%`)<br>**13.9x** | 22.9 KB (`+191%`)<br>**15.2x** | 28.5 KB (`+262%`)<br>**16.4x** | 992 -> 1,456 B |
| **ARM Cortex-M3** | 7.9 KB | 13.5 KB (`+71%`)<br>**5.0x** | 17.0 KB (`+115%`)<br>**7.0x** | 22.4 KB (`+184%`)<br>**9.5x** | 24.1 KB (`+206%`)<br>**10.0x** | 29.7 KB (`+277%`)<br>**10.9x** | 992 -> 1,452 B |
| **ARM Cortex-M0+** | 8.0 KB | 9.9 KB (`+24%`)<br>**2.0x** | 19.9 KB (`+148%`)<br>**5.3x** | 22.8 KB (`+184%`)<br>**6.2x** | 27.3 KB (`+240%`)<br>**6.9x** | 29.7 KB (`+270%`)<br>**7.3x** | 1,020 -> 1,560 B |
| **AVR (ATmega2560)** | 14.8 KB | 21.4 KB (`+45%`)<br>**1.8x** | 26.7 KB (`+81%`)<br>**2.7x** | 38.3 KB (`+159%`)<br>**5.6x** | 49.6 KB (`+235%`)<br>**7.5x** | 62.7 KB (`+324%`)<br>**8.4x** | 1,599 -> 1,818 B |
| **MSP430 (MPY32)** | 10.5 KB | 14.0 KB (`+33%`)<br>**2.2x** | 18.1 KB (`+73%`)<br>**3.3x** | 22.5 KB (`+115%`)<br>**3.9x** | 31.6 KB (`+201%`)<br>**4.7x** | 39.7 KB (`+278%`)<br>**5.1x** | 848 -> 930 B |
| **MSP430 (SW mult)** | 10.4 KB | 14.4 KB (`+39%`)<br>**2.4x** | 18.5 KB (`+79%`)<br>**4.0x** | 22.1 KB (`+113%`)<br>**4.5x** | 30.4 KB (`+194%`)<br>**6.9x** | 41.8 KB (`+303%`)<br>**8.4x** | 834 -> 1,366 B |
| **PIC18 (XC8)** | 20.1 KB | 24.4 KB (`+22%`)<br>**2.1x** | 29.4 KB (`+46%`)<br>**3.2x** | 34.8 KB (`+73%`)<br>**3.8x** | 50.3 KB (`+150%`)<br>**6.2x** | 66.1 KB (`+229%`)<br>**7.6x** | 1,321 -> 1,809 B |
| **16-bit PIC (PIC24/dsPIC)** | 16.4 KB | 21.3 KB (`+30%`)<br>**1.9x** | 26.3 KB (`+60%`)<br>**2.8x** | 31.0 KB (`+89%`)<br>**3.2x** | 42.4 KB (`+158%`)<br>**6.0x** | 59.5 KB (`+263%`)<br>**6.9x** | 1,028 -> 1,402 B |
| **dsPIC33A (XC-DSC)** | 22.5 KB | 28.1 KB (`+25%`)<br>**1.3x** | 32.7 KB (`+45%`)<br>**1.8x** | 37.0 KB (`+64%`)<br>**2.2x** | 42.8 KB (`+90%`)<br>**2.6x** | 49.5 KB (`+120%`)<br>**2.8x** | 1,152 -> 1,604 B |
| **MIPS32 (PIC32, XC32)** | 17.9 KB | 25.8 KB (`+45%`)<br>**3.2x** | 32.8 KB (`+84%`)<br>**5.2x** | 37.7 KB (`+111%`)<br>**6.3x** | 46.0 KB (`+157%`)<br>**7.3x** | 64.3 KB (`+260%`)<br>**8.0x** | 1,028 -> 1,112 B |
| **RISC-V (RV32IMAC)** | 10.9 KB | 16.0 KB (`+46%`)<br>**2.5x** | 20.6 KB (`+89%`)<br>**3.7x** | 26.4 KB (`+141%`)<br>**4.8x** | 30.7 KB (`+181%`)<br>**5.3x** | 39.8 KB (`+265%`)<br>**5.5x** | 964 -> 1,444 B |
| **RISC-V (RV64IMAC)** | 11.3 KB | 15.9 KB (`+41%`)<br>**2.8x** | 21.6 KB (`+92%`)<br>**4.1x** | 28.4 KB (`+152%`)<br>**5.8x** | 32.9 KB (`+192%`)<br>**6.3x** | 34.8 KB (`+209%`)<br>**6.4x** | 1,032 -> 1,608 B |
| **ARM64 (AArch64)** | 25.7 KB | 36.7 KB (`+43%`)<br>**1.6x** | 45.3 KB (`+76%`)<br>**2.7x** | 53.5 KB (`+108%`)<br>**3.0x** | 81.4 KB (`+217%`)<br>**3.5x** | 635.6 KB (`+2376%`)<br>**4.1x** | 1,112 -> 3,096 B |
| **x86-64 (`gcc -O2`)** | 22.8 KB | 32.5 KB (`+42%`)<br>**1.8x** | 48.5 KB (`+112%`)<br>**3.6x** | 74.5 KB (`+226%`)<br>**4.9x** | 102.6 KB (`+349%`)<br>**5.5x** | 685.2 KB (`+2899%`)<br>**6.4x** | 1,176 -> 11,076 B |

*Note:* `KB` = `bytes / 1024`. On 16-bit PIC (XC16), code size is reported in 24-bit instruction-byte units from the linker map.

</details>

For opt-in **X25519** and **Ed25519** (`L0`–`L6`) size, RAM, and speed tables across all architectures, see [OPTIMIZATION.md](OPTIMIZATION.md) (§6–§7).

### Opt-In Optimizations ###

The options below are **not enabled by default** across general builds (either because they trade significantly more RAM/Flash than the main ladder or only help a single curve in multi-curve builds). Define them with `-D<option>=<value>` when compiling `uECC.c` (or via CMake options such as `UECC_SECP256K1_GLV=ON`, `UECC_SECP256K1_GLV_ECDH=ON`, and `UECC_EXTRA_DEFINES`).

| Option | Effect | Extra Cost / Caveat | Default |
| --- | --- | --- | --- |
| **`uECC_SECP256K1_GLV=1`** | Uses the `secp256k1` GLV endomorphism in `uECC_verify()`, cutting point doublings in half (**~37–41% faster** `secp256k1` verification). Requires `uECC_VERIFY_METHOD=3`. | `+0.9–3.0 KB` code (single-curve) / larger in multi-curve builds with no gain on other curves; adds **~0 B** peak RAM over L6. | Auto at **L6** when `secp256k1` is the *only* Weierstrass curve (or on x86-64/ARM64); **opt-in** otherwise (`0`). |
| **`uECC_SECP256K1_GLV_ECDH=1`** | Uses constant-time GLV decomposition in `uECC_shared_secret()` for `secp256k1` (**~36–44% faster** ECDH). Requires `uECC_MULT_WINDOW` (`4` or `5`). | `+0.9–2.1 KB` code (single-curve) or `+1.4–3.9 KB` (5-curve), `+0–96 B` RAM. | Auto at **L6** when `secp256k1` is the *only* Weierstrass curve (or on x86-64); **opt-in** otherwise (`0`). |
| **`uECC_VERIFY_G_WINDOW=6`..`8`** | Larger precomputed ROM generator table for `uECC_VERIFY_METHOD=3` (default is `4` at L5, `5` at L6 — except multi-curve MSP430 MPY16/SW at `4`, and `8` on x86-64/ARM64 at L5+). | Only ~`+1.7–4%` extra Verify speedup for `+0.5–1.5 KB` per curve at `6` (`+1.5–4.6 KB` at `7`). | **Opt-in** on embedded targets (default `4` or `5`). |
| **`uECC_FIXED_BASE_COMB=3` + `uECC_COMB_TEETH=5`** | 64-point fixed-base generator table (`~11–17%` faster KeyGen/Sign than 32-point). | Automatic at **L6** for single-curve builds (`+2.1–3.4 KB`), but adds **`+8.7–13.1 KB` ROM** across 5 curves (overflows 48 KB MSP430 small-model ROM). | Single-curve **L6** only; **opt-in** for multi-curve builds. |

For every individual algorithmic and assembly-tier override macro, see [OPTIMIZATION.md](OPTIMIZATION.md).

### Compilation Notes ###

 * Should compile with any C/C++ compiler that supports `stdint.h` (including Visual Studio 2013+).
 * To change any compile-time option (such as `uECC_OPTIMIZATION_LEVEL`), pass it when compiling `uECC.c` (e.g. `-DuECC_OPTIMIZATION_LEVEL=3` in your Makefile or `-DUECC_OPTIMIZATION_LEVEL=3` in CMake).
 * `uECC_WORD_SIZE` (`1`, `2`, `4`, or `8` bytes) is detected automatically if not defined; `2` (16-bit words) is intended for 16-bit platforms.
 * `uECC_CONSTANT_TIME` (`0` or `1`, default `0`; other values emit `#error`) controls whether low-level primitives execute in constant time on secret data. When `uECC_CONSTANT_TIME=0`, high-level scalar multiplication avoids secret-dependent scalar-bit branches and Weierstrass secret-key operations (`uECC_shared_secret()`, `uECC_compute_public_key()`, `uECC_sign_deterministic*()`, `uECC_sign*_sha*()`, `uECC_point_mult()`) **require** a functioning RNG set via `uECC_set_rng()` (failing closed if unset) to blind projective `Z` and ECDSA `k` inversions; X25519/Ed25519 secret operations opportunistically randomize projective `Z` when an RNG is set (falling back to `Z = 1` without failing if unset) and always keep their secret inversions constant-time. Defining `uECC_CONSTANT_TIME=1` makes all operations on secret data (`uECC_shared_secret()`, `uECC_make_key()`, `uECC_compute_public_key()`, the secret inputs of `uECC_sign*()` — including deterministic, recoverable, and SHA wrappers — the scalar of `uECC_point_mult()`, `uECC_x25519*()`, and `uECC_ed25519*_sign()` / key derivation) execute in constant time at optimization levels `>= 1` (level `0` with `uECC_CONSTANT_TIME=1` emits a compile-time `#error`) on supported architectures (x86-64, ARM64, ARM, AVR, MSP430, PIC18, PIC24/dsPIC, dsPIC33A, MIPS32, RISC-V RV32IM/RV64IM) without depending on an RNG for blinding, assuming fixed-latency hardware multiply instructions on the target core (see the ARM, MIPS32, and RISC-V notes below for cores with early-out multipliers). Note that `uECC_point_mult()` treats its input `point` as public (only `scalar` is secret, matching `uECC_shared_secret()`).
 * `uECC_CACHE_SAFE` (default `1` on x86-64 and ARM64, `0` on embedded targets) eliminates secret-dependent memory-access / pointer-swapping patterns that can leak via data caches (disables Weierstrass/X25519 pointer XOR swaps in favor of fixed-address conditional swaps, and uses fixed-address masked copy in `uECC_vli_mmod()` under `uECC_CONSTANT_TIME=1`). Define `-DuECC_CACHE_SAFE=1` to opt in on cached embedded/SoC cores (e.g. Cortex-A/R, Cortex-M7/M55/M85, cached MIPS/RISC-V, 32-bit x86), or `-DuECC_CACHE_SAFE=0` to opt out on desktop.
 * **XIP-cached MCUs (e.g. RP2040/RP2350, ESP32):** At higher optimization levels (`L5`–`L6`), scanning precomputed comb tables from external QSPI Flash can thrash small XIP caches. On non-AVR targets you can override `uECC_COMB_PROGMEM` to place lookup tables in SRAM (or place `uECC.o` in SRAM via your linker script); see [OPTIMIZATION.md](OPTIMIZATION.md) (§4C) for details.
 * **ARM / Thumb:** When compiling for Thumb-1 — or for ARM/Thumb-2 at `uECC_OPTIMIZATION_LEVEL >= 2` (or level 1 when all enabled curves share one word size) — you must pass `-fomit-frame-pointer` (enabled automatically at `-O1` or higher). Inline assembly requires a GNU-compatible compiler (GCC, Clang, or Keil AC6); IAR, Keil AC5 (`armcc`), and MSVC ARM automatically fall back to portable C. When `__ARM_NEON` is enabled on little-endian ARM32/Thumb-2, `uECC_ARM_NEON` automatically accelerates comb/window scans and SHA-256/512 (`L3+` Weierstrass, `L6` Curve25519). Under `uECC_CONSTANT_TIME=1`, Cortex-M0/M0+/M4/M7/M33 execute with fixed-latency multiplies, whereas **Cortex-M3** (`UMULL`/`UMLAL`/`SMULL`/`SMLAL`, 3–5 cycles) and legacy ARMv4T/v5TE cores have operand-dependent early-out long multipliers that can exhibit microarchitectural timing variation on local/physical measurements.
 * **ARM64 (AArch64):** Automatically detected with GCC or Clang (`uECC_arm64`, `uECC_WORD_SIZE=8`). Uses native 64-bit `mul`/`umulh`/`adds`/`adcs` assembly (`uECC_ARM64_ASM=1`), 62-bit SafeGCD (`uECC_ARM64_SAFEGCD62=1`), SHA-256/512 assembly (`uECC_ARM64_SHA_ASM=1` at `L3+`, automatically using ARMv8 SHA2 crypto instructions when `__ARM_FEATURE_SHA2` / `__ARM_FEATURE_SHA512` are enabled), and desktop 0-doubling fixed-base tables at `L6` (`uECC_ARM64_DESKTOP_TABLES=1` on little-endian AArch64).
 * **x86-64:** Automatically detected with GCC or Clang (`uECC_x86_64`, `uECC_WORD_SIZE=8`). Uses baseline `mulq`/`adcq` assembly from `L1+`, register-resident P-256 point assembly (`uECC_X64_P256_POINT_ASM=1`) and AVX2+BMI2 SHA-512 (`uECC_X64_SHA512_OPT=1`) from `L4+`, frontier X25519/SafeGCD optimizations from `L5+`, and desktop 0-doubling tables + AVX-512 IFMA Weierstrass/Curve25519 engines at `L6`. At `L4+` on GCC >= 6 or Clang, `uECC_X64_RUNTIME_DISPATCH=1` automatically detects `BMI2+ADX`, `AVX2`, `AVX-512 IFMA`, and `SHA-NI` via CPUID at runtime so a single portable `gcc -O2` binary gets full modern-CPU performance (or compile with `-mbmi2 -madx` / `-march=icelake-client` / `-march=native` for static ISA selection without dispatch overhead).
 * **AVR:** Must be compiled with optimizations enabled (`-O1` or higher). MCUs without hardware `mul` / `movw` instructions (such as ATtiny84/ATtiny85) automatically fall back to C for multiplication, squaring, safegcd, `secp256k1` reduction, Brainpool Montgomery reduction, and X25519/Ed25519 field arithmetic.
 * **MSP430 / MSP430X:** Supports classic CPU and MSP430X in both small and large memory models. `uECC_MSP430_HWMULT` selects the hardware multiplier (`32` for MPY32, `16` for MPY16) or constant-time software multiplication (`0`), detected automatically from the `-mmcu` device header (GCC's `-mhwmult` does not affect it; define `uECC_MSP430_HWMULT=0` explicitly to disable). `uECC_MSP430_DISABLE_INTERRUPTS` (default `1`) disables interrupts while using the hardware multiplier, and `uECC_MSP430_MPY_BASE` overrides the hardware multiplier register base address (see `platform-specific.inc`). With Clang, pass `-fno-integrated-as` (Clang does not support `-mlarge`).
   * For 256-bit curves in the small memory model, peak RAM (static + stack) is ~`630–850 B` at levels 1–3, ~`890–1,055 B` at levels 4–5, and ~`890–930 B` (HW mult) / ~`1,330–1,370 B` (SW mult) at level 6 (add ~`100–150 B` for `-mlarge`, plus your application and ISR stack). Devices with 512 B RAM or less are too small.
 * **PIC18 (XC8):** Automatically detected with Microchip XC8 (tested with XC8 v3.10 at `-O2` on PIC18F57Q84, PIC18F47K42, and PIC18F46K22):
   * Use XC8's default compiled stack or `-mstack=hybrid` (`-mstack=reentrant` is not supported due to its 128-byte frame limit).
   * Do not call uECC functions from interrupt handlers (compiled stack is not reentrant and XC8 does not track register usage inside inline assembly).
   * With `uECC_vli.h`, all `uECC_word_t` pointers must point to RAM.
   * Keep the RNG callback passed to `uECC_set_rng()` free of local variables (call a helper function instead) to avoid an XC8 v3.10 compiled-stack overlap bug on calls through function pointers.
   * Peak RAM for 256-bit curves is ~`1.26–1.59 KB` at levels 1–4 and ~`1.80–1.81 KB` at levels 5–6; devices with less than 2 KB RAM are too small for 256-bit curves.
 * **16-bit PIC (PIC24F/H/E, dsPIC30F, dsPIC33F/E/C):** Automatically detected with Microchip XC16 (tested v2.10 at `-O2`) and XC-DSC (tested v4.00, dsPIC33 only). Do not change `PSVPAG`/`DSRPAG` while uECC runs (ISRs must restore them, as `auto_psv` does). On EDS parts (>30 KB RAM, e.g. dsPIC33EP512MU810), pass `-mno-eds-warn` if stack and buffers stay in the first 32 KB of RAM. Peak RAM for 256-bit curves is ~`1.0–1.17 KB` at levels 1–4 and ~`1.36–1.40 KB` at levels 5–6 with XC16 (XC-DSC adds ~50–60 B stack).
 * **MIPS32 (PIC32MX / MZ / MK / MM, XC32):** Automatically detected for MIPS32 releases 1–5 with HI/LO multiply (MIPS32 or microMIPS, not MIPS16; tested with XC32 v5.10 at `-O2`). Multiplications and `uECC_SAFEGCD=1` matrix updates are scheduled to hide the 1–2-cycle `rt`-dependent early exit of fixed-latency and PIC32 fast-MDU cores (PIC32MX/MZ/MK/MM — M4K / microAptiv fast MDU; level 0 is disallowed with `uECC_CONSTANT_TIME=1`). Area-optimized MIPS32 cores synthesized with an iterative multi-cycle MDU (up to 16–32 cycles with operand-dependent early exit) may still exhibit multiply timing variation under `uECC_CONSTANT_TIME=1`. Peak RAM for 256-bit curves is ~`0.82–1.03 KB` at levels 1–3 and ~`0.87–1.26 KB` at levels 4–6.
 * **dsPIC33A (32-bit DSC, XC-DSC):** Automatically detected with Microchip XC-DSC (tested v4.00 at `-O1`/`-O2`/`-Os`). Assembly does not touch DSP accumulators or `W14` (any temporary `W15` stack scratch is balanced and restored); the 32x32 multiplier is single-cycle for all operands (level 0 is disallowed with `uECC_CONSTANT_TIME=1`). Peak RAM for 256-bit curves is ~`1.07–1.38 KB` at levels 1–4 and ~`1.32–1.60 KB` at levels 5–6.
 * **RISC-V (RV32 / RV64):** Automatically detected for both RV32 (`uECC_riscv32`, 32-bit words) and RV64 (`uECC_riscv64`, 64-bit words). GNU-compatible compilers (GCC, Clang) targeting 32-register cores with the M extension (`__riscv_mul`, excluding RV32E) use branchless inline assembly without requiring `-fomit-frame-pointer` (tested with `riscv64-unknown-elf-gcc` and Clang at `-Os`/`-O2`), and automatically leverage `Zba`/`Zbb` bitmanip (`uECC_RV_BITMANIP`) and RISC-V Vector (`uECC_RVV` at `L2+` when `__riscv_vector` is defined); RV32EM cores (16 registers with M) fall back to portable C with hardware multiply and branchless carry propagation. M-less RV32I/RV32E/RV64I cores (without `__riscv_mul`) fall back to portable C paired with branchless constant-time shift-and-add inline assembly (`asm_riscv_nomul.inc`, at most 6 live registers so RV32EC works without spills) at `L >= 1` on GCC/Clang, supporting `uECC_CONSTANT_TIME=1` with zero variable-time runtime multiply calls on secret data (non-GNU compilers without `__riscv_mul` emit a compile-time `#error` under `uECC_CONSTANT_TIME=1`). Under `uECC_CONSTANT_TIME=1` on cores with M, fixed-latency M-extension multipliers (e.g. cores implementing `Zkt` or fixed-cycle multipliers) are assumed; area-optimized soft-cores with iterative early-out multipliers may exhibit operand-dependent multiply latency. Peak RAM for 256-bit curves is ~`0.75–1.07 KB` at levels 1–5 and ~`1.41–1.44 KB` at level 6 on RV32IMAC (~`0.88–1.26 KB` at levels 1–5 and ~`1.48–1.61 KB` at level 6 on RV64IMAC).
 * **Windows (including UWP and Xbox):** Link against `bcrypt.lib` (uses CNG `BCryptGenRandom`).
