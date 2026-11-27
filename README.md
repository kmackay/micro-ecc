micro-ecc
==========

A small and fast ECDH and ECDSA implementation for 8-bit, 32-bit, and 64-bit processors.

The static version of micro-ecc (ie, where the curve was selected at compile-time) can be found in the "static" branch.

Features
--------

 * Resistant to known side-channel attacks.
 * Written in C, with optional inline assembly for AVR, ARM, Thumb, MSP430, MIPS (including PIC32M), PIC18, 16-bit PIC (PIC24 and dsPIC) and dsPIC33A platforms.
 * Supports 8, 32, and 64-bit architectures.
 * Small code size.
 * No dynamic memory allocation.
 * Support for 5 standard curves: secp160r1, secp192r1, secp224r1, secp256r1, and secp256k1.
 * BSD 2-clause license.

Usage Notes
-----------
### Point Representation ###
Compressed points are represented in the standard format as defined in http://www.secg.org/sec1-v2.pdf; uncompressed points are represented in standard format, but without the `0x04` prefix. All functions except `uECC_decompress()` only accept uncompressed points; use `uECC_compress()` and `uECC_decompress()` to convert between compressed and uncompressed point representations.

Private keys are represented in the standard format.

### Using the Code ###

You can integrate micro-ecc in whichever way best fits your build system:

* **Direct source inclusion:** Copy (or submodule/symlink) the micro-ecc files into your project, compile `uECC.c`, and `#include "uECC.h"`.
* **CMake:** Add the repository via `add_subdirectory()` or `FetchContent` and link against `micro-ecc::micro-ecc`. Compile-time options are exposed as CMake cache variables (e.g. `UECC_OPTIMIZATION_LEVEL`, `UECC_CONSTANT_TIME`, `UECC_SUPPORTS_SECP256R1`, `UECC_EXTRA_DEFINES`):
  ```bash
  cmake -B build -DUECC_OPTIMIZATION_LEVEL=3 -DUECC_CONSTANT_TIME=ON
  cmake --build build
  ctest --test-dir build --output-on-failure
  ```
* **Make:** Build `build/libuECC.a` or run the standalone C tests directly:
  ```bash
  make                                           # builds build/libuECC.a
  make test                                      # builds & runs standalone C tests
  make CC=arm-none-eabi-gcc AR=arm-none-eabi-ar \
       CFLAGS="-mcpu=cortex-m4 -mthumb -Os" UECC_OPTIMIZATION_LEVEL=3
  ```
* **Arduino:** Use the Library Manager to download micro-ecc (**Sketch**=>**Include Library**=>**Manage Libraries**), then include it via **Sketch**=>**Import Library**.

See `uECC.h` for API documentation and [test/README.md](test/README.md) for the cross-architecture verification scripts, benchmarks, and simulators.

### Optimization Levels ###

`uECC_OPTIMIZATION_LEVEL` (0 - 5, default 2) trades code size (and RAM at higher levels) for speed. Each level 1 - 5 monotonically increases code size and reduces execution time across all supported architectures (see [Per-Architecture Optimization Details](#per-architecture-optimization-details) below for exact measurements and per-target defaults):

 * **0** - Smallest code. Uses generic (bit-by-bit) modular reduction for all arithmetic; unusably slow for most applications.
 * **1** - Smallest practical build. Adds curve-specific fast reductions, Montgomery multiplication mod `n` (except compact ARM L1), and compact looped assembly primitives on embedded targets (plus single-word-size unrolled `add`/`sub`/`rshift1` on ARM, and constant-time assembly reductions on dsPIC33A and MIPS32). Uses `uECC_P256_MONTGOMERY=1` on dsPIC33A and generic C platforms.
 * **2** *(default)* - Best code-size-to-speed sweet spot. Adds constant-time assembly reductions and `uECC_P256_MONTGOMERY=1` across all targets. On ARM Thumb-2/ARM32, adds `mont_modn`, unrolled/UMAAL assembly `mult`, fused single-curve `secp256r1` multiplication, and assembly `modAdd`/`modSub`. On Thumb-1, adds `mont_modn` and row-loop `uECC_SQUARE_FUNC=1`. On AVR, MSP430 SW, PIC18, and PIC24, adds compact looped `uECC_SQUARE_FUNC=1`; on MSP430 MPY, adds unrolled `add`/`sub`/`rshift1` and assembly `modAdd`/`modSub`. On dsPIC33A and MIPS32, adds unrolled assembly `mult` (plus `uECC_SAFEGCD=1` on MIPS32). On generic C, adds `uECC_SQUARE_FUNC=1` and `uECC_SAFEGCD=1`.
 * **3** - Mid-high speed tier. Adds the 8-point fixed-base comb (`uECC_FIXED_BASE_COMB=1`, ~2.5x faster KeyGen/Sign) on ARM Thumb-2/ARM32, MSP430 MPY, dsPIC33A, MIPS32, and generic C; adds Karatsuba or unrolled assembly multiplication on Thumb-1, AVR, MSP430 MPY/SW, PIC18, and PIC24 (plus assembly `modAdd`/`modSub` on PIC24 and MIPS32, and `uECC_SQUARE_FUNC=1` on ARM Thumb-2/ARM32 and dsPIC33A).
 * **4** - High speed tier. Adds `uECC_VERIFY_METHOD=1` (JSF verification) on ARM, MSP430, dsPIC33A, MIPS32, and generic C; `uECC_SAFEGCD=1` on ARM Thumb-2/ARM32 and dsPIC33A; `uECC_FIXED_BASE_COMB=1` on Thumb-1, AVR, MSP430 SW, PIC18, and PIC24; `uECC_MULT_WINDOW=3` on Thumb-1, MSP430, generic C, and ARM `secp256k1`-only builds; unrolled/Karatsuba `uECC_SQUARE_FUNC=1` on AVR, PIC18, PIC24, and MIPS32 (plus unrolled `add`/`sub` on AVR).
 * **5** - Maximum speed. Upgrades to the 16-point 2-table fixed-base comb (`uECC_FIXED_BASE_COMB=2`) on all platforms; enables `uECC_MULT_WINDOW=4` on Thumb-1, AVR, MSP430, PIC18, PIC24, dsPIC33A, MIPS32, generic C, and ARM `secp256k1`-only builds (`uECC_MULT_WINDOW=3` on ARM non-UMAAL for non-`secp160r1` curves); adds `uECC_VERIFY_METHOD=1` on AVR, PIC18, and PIC24 (`uECC_VERIFY_METHOD=2` on generic C); adds unrolled/Karatsuba `uECC_SQUARE_FUNC=1` on MSP430, assembly `modAdd`/`modSub` on AVR and MSP430 SW, and unrolled `clear`/`set`/`rshift1` on AVR.

### Compilation Notes ###

 * Should compile with any C/C++ compiler that supports stdint.h (this includes Visual Studio 2013).
 * If you want to change the defaults for any of the uECC compile-time options (such as `uECC_OPTIMIZATION_LEVEL`), you must change them in your Makefile or similar so that uECC.c is compiled with the desired values (ie, compile uECC.c with `-DuECC_OPTIMIZATION_LEVEL=3` or whatever).
 * `uECC_WORD_SIZE` (1, 2, 4 or 8 bytes) is set automatically based on the platform if not defined; 2 (16-bit words) is intended for 16-bit platforms.
 * `uECC_CONSTANT_TIME` (default 0) controls whether low-level primitives execute in constant time on secret data. When 0, high-level scalar multiplication remains constant-time, while low-level operations such as modular addition/subtraction and modular inversion use faster/smaller variable-time implementations where beneficial. Define `uECC_CONSTANT_TIME=1` to make all operations on secret data (`uECC_shared_secret()`, `uECC_make_key()`, `uECC_compute_public_key()`, and the secret inputs of `uECC_sign()`) execute in constant time at optimization levels >= 1 on supported embedded architectures (ARM, AVR, MSP430, PIC18, PIC24/dsPIC, dsPIC33A, MIPS32).
 * `uECC_SAFEGCD` selects the modular inversion algorithm: 0 for the binary extended Euclidean algorithm (variable-time), 1 for constant-time safegcd with 30-bit limbs (needs a fast 32x32->64-bit multiply; not supported on AVR or PIC18 — emits `#error`), or 2 for constant-time safegcd with 14-bit limbs (only needs 16x16->32-bit multiplies; intended for 8-bit, 16-bit, and Thumb-1 targets when `uECC_CONSTANT_TIME=1`). When `uECC_CONSTANT_TIME` is 0, the default is 1 at levels >= 2 on MIPS32 and 32/64-bit generic C, 1 at levels >= 4 on ARM Thumb-2/ARM32 and dsPIC33A, and 0 elsewhere. When `uECC_CONSTANT_TIME` is 1 (at levels >= 1), the default is 2 on 8-bit, 16-bit, and Thumb-1 targets, and 1 on 32/64-bit targets.
 * `uECC_FIXED_BASE_COMB` selects fixed-base signed comb precomputation for generator `G` (`uECC_make_key()`, `uECC_compute_public_key()`, and `uECC_sign()`): 0 disables the comb table (smallest code size), 1 uses an 8-point table (~320-512 B ROM per enabled curve, ~2.3-2.9x faster KeyGen/Sign), and 2 uses a 16-point 2-table comb (~640-1024 B ROM per enabled curve, ~2.6-3.7x faster KeyGen/Sign). Defaults to 0 at levels 0-2, 1 at levels 3-4 (or level 4 on Thumb-1, AVR, MSP430 SW, PIC18, and PIC24), and 2 at level 5.
 * `uECC_MULT_WINDOW` selects the constant-time variable-base scalar multiplication algorithm used by `uECC_shared_secret()` (and by `uECC_make_key()`/`uECC_sign()` if `uECC_FIXED_BASE_COMB` is 0): 0 uses the Co-Z Montgomery ladder (smallest code and stack/RAM), 3 uses a 3-bit regular signed-digit windowed Jacobian method (`{3P, 5P, 7P}` in RAM), and 4 uses a 4-bit window (`{3P..15P}` in RAM). Defaults are chosen per architecture (see below); notably, on ARM with `UMAAL`, `uECC_MULT_WINDOW` stays 0 for `a = -3` curves because Co-Z is both smaller and faster.
 * `uECC_VERIFY_METHOD` selects the multi-scalar multiplication method in `uECC_verify()`: 0 uses binary Shamir's trick (`{G, Q, G+Q}`, smallest code and stack/RAM), 1 uses Solinas Joint Sparse Form (`{G, Q, G+Q, G-Q}`, ~10-17% faster verification), and 2 uses interleaved 4-bit wNAF (`{1,3,5,7}G` and `{1,3,5,7}Q`, ~15-23% faster verification, 0 ROM tables, higher stack usage). Defaults to 0 at levels 0-3, 1 at levels 4-5 (level 5 on AVR/PIC18/PIC24), and 2 at level 5 on generic C.
 * `uECC_P256_MONTGOMERY` uses constant-time 96-bit block Montgomery reduction (zero multiplies, single conditional subtraction of `p`) for `secp256r1` field arithmetic instead of Solinas reduction. All public APIs (including `uECC_vli.h`) remain in standard integer representation. Defaults to 1 at levels >= 1 on dsPIC33A and generic C, 1 at levels >= 2 on all other architectures, and 0 at level 0.
 * `uECC_SECP256K1_GLV` (default 0) enables the secp256k1 GLV endomorphism in `uECC_verify()` when `uECC_SUPPORTS_secp256k1` is enabled, halving point doublings from 255 to 128 (~31-40% faster with `uECC_VERIFY_METHOD` 0/1 via 2x JSF, or ~39-47% faster with `uECC_VERIFY_METHOD` 2 via 4x 4-bit wNAF; adds ~1.6-6.3 KB code plus 192 B constants in ROM/PROGMEM and ~480-1150 B RAM).
 * Compile-time `#error` / `#warning` diagnostics (non-MSVC compilers) catch unsupported or strictly-lossy option combinations (such as `uECC_SAFEGCD=1` on AVR/PIC18/Thumb-1/16-bit targets, `uECC_SAFEGCD=2` on 32/64-bit targets or at `CT=0` where strictly slower, `uECC_P256_MONTGOMERY=1` at level 1 on 8/16-bit targets, or `uECC_MULT_WINDOW=3/4` on ARM `UMAAL` for `a = -3` curves).
 * When compiling for a Thumb-1 platform, you must use the `-fomit-frame-pointer` GCC option (this is enabled by default when compiling with `-O1` or higher).
 * When compiling for an ARM/Thumb-2 platform with `uECC_OPTIMIZATION_LEVEL` >= 2 (or at level 1 when all enabled curves share one word size), you must use the `-fomit-frame-pointer` GCC option (this is enabled by default when compiling with `-O1` or higher).
 * When compiling for AVR, you must have optimizations enabled (compile with `-O1` or higher).
 * On MSP430 (classic CPU and MSP430X, small and large memory models), `uECC_MSP430_HWMULT` selects the hardware multiplier (32 for MPY32, 16 for MPY16) or constant-time software multiplication (0). By default it is detected from the device header selected with `-mmcu` (0 if there is no device header, e.g. with only `-mcpu`); GCC's `-mhwmult` option does not affect it, so to avoid the hardware multiplier on a device that has one, define `uECC_MSP430_HWMULT=0`. The multiplier address (`uECC_MSP430_MPY_BASE`) also comes from the device header by default. `uECC_MSP430_DISABLE_INTERRUPTS` (default 1) disables interrupts while uECC uses the hardware multiplier. See uECC.h for details. When compiling the MSP430 assembly with clang, use `-fno-integrated-as` (clang's integrated MSP430 assembler rejects some valid instructions); clang does not support the MSP430X large memory model (`-mlarge`).
   * For 256-bit curves in the small memory model, peak stack usage is ~660–780 B at levels 1–3, ~990–1,110 B at level 4, and ~1,280–1,370 B at level 5 (add ~100–150 B for the MSP430X large memory model `-mlarge`, plus your own stack and interrupt handlers). Devices with 512 bytes of RAM or less are too small.
 * PIC18 is supported with Microchip's XC8 compiler (tested with XC8 v3.10 at `-O2`, the highest level of its free edition, in simulation on PIC18F57Q84, PIC18F47K42 and PIC18F46K22) and is detected automatically. Notes:
   * Use XC8's default compiled stack or `-mstack=hybrid`. `-mstack=reentrant` is not supported (some uECC functions need more than the 128-byte limit for a reentrant stack frame).
   * Do not call uECC functions from interrupt handlers: XC8 does not know which registers the assembly uses, and the compiled stack is not reentrant.
   * Each uECC function copies the curve parameters to RAM (and the assembly only reads RAM), so with the VLI functions in uECC_vli.h, all `uECC_word_t` pointers must point to RAM.
   * XC8 v3.10 can place the local variables of a function that is called through a function pointer on top of the function's own parameters. uECC works around this for its own function pointers, but the RNG function passed to `uECC_set_rng()` is also called through a pointer, so keep it free of local variables (for example, make it call another function that does the work).
   * Peak RAM (including XC8's compiled stack and the RAM copy of the curve) for 256-bit curves is ~1.5–1.8 KB at levels 1–4 and ~2.3 KB at level 5 (see the PIC18 table below). Devices with less than 2 KB of RAM are too small for the 256-bit curves.
 * 16-bit PICs (PIC24F/H/E, dsPIC30F and dsPIC33F/E/C) are supported with Microchip's XC16 compiler (tested with XC16 v2.10 at `-O2`, the highest level of its free edition) and XC-DSC compiler (tested with XC-DSC v4.00, dsPIC33 only), and are detected automatically. dsPIC33A devices have a 32-bit core and use their own assembly code (see below). Tested in simulation on PIC24FJ1024GB610, PIC24HJ256GP610A, dsPIC33EP512MU810 and dsPIC33CK256MP508. Notes:
   * uECC reads the curve parameters through the compiler's default mapping of constant data into data space (program space visibility), like any other `const` data, so do not change the PSV/EDS page registers (PSVPAG or DSRPAG) while a uECC function runs (interrupt handlers that change them must restore them, as the compilers' `auto_psv` handlers do).
   * On devices with extended data space (more than about 30 KB of RAM, e.g. dsPIC33EP512MU810), XC16 and XC-DSC warn "Taking the address of ... may require an extended pointer" for uECC's local arrays. The warnings are harmless as long as the stack and the buffers passed to uECC are in the first 32 KB of RAM (the linker's default for the stack); compile with `-mno-eds-warn` to suppress them.
   * Peak RAM (static + stack) for 256-bit curves is ~1.1–1.2 KB at levels 1–4 and ~1.6 KB at level 5 with XC16 (XC-DSC adds ~50–60 B stack and ~5–10% code; see the PIC24 table below). Add the stack needed by your own code and interrupt handlers.
 * MIPS32 (release 1 to 5, with the HI/LO multiply unit; MIPS32 or microMIPS code, not MIPS16) is detected automatically and uses assembly code; this includes PIC32MX, PIC32MZ, PIC32MK and PIC32MM with Microchip's XC32 compiler (tested with XC32 v5.10 at `-O2`, the highest level of its free edition, in simulation). Notes:
   * On some MIPS cores (for example the M4K core of PIC32MX), multiplications finish sooner when an operand fits in 16 bits. The assembly code, and the multiplications that the C code does through hooks defined in asm_mips.inc, are scheduled so that their timing does not depend on the data; the generic C code of level 0 is still not constant time (XC32 compiles some of its carry computations to branches). The safegcd inversion with 30-bit limbs (`uECC_SAFEGCD` 1) uses assembly matrix updates scheduled the same way, so both safegcd options are constant time on MIPS.
   * Peak RAM for 256-bit curves is ~0.9–1.3 KB at levels 1–4 and ~1.7 KB at level 5 (see the MIPS32 table below).
 * dsPIC33A (dsPIC33AK, the 32-bit DSC core) is supported with Microchip's XC-DSC compiler (tested with XC-DSC v4.00 at `-O2`, `-O1` and `-Os`, in simulation on dsPIC33AK128MC106 and dsPIC33AK512MPS512) and is detected automatically; it uses its own assembly code (platform `uECC_dspic33a`, word size 4). Notes:
   * The assembly code doesn't use the DSP accumulators, and doesn't touch W14 (frame pointer) or W15. The 32x32-bit multiplier takes one cycle for any operands, and all branches depend only on the operand sizes. The generic C code of level 0 is not constant time (XC-DSC compiles some of its carry computations to branches).
   * Peak RAM for 256-bit curves is ~1.2–1.5 KB at levels 1–4 and ~1.9 KB at level 5 (see the dsPIC33A table below).
 * When building for Windows, you will need to link in the `advapi32.lib` system library.

### Per-Architecture Optimization Details ###

The tables below document how each optimization behaves on every supported target architecture, measured on single-curve `secp256r1` (`uECC_CONSTANT_TIME=0`) unless noted otherwise.

 * **Code** is `.text` + `.rodata` (or total program memory on Microchip XC toolchains).
 * **RAM** is static RAM (`.data` + `.bss`) plus peak stack across `uECC_shared_secret()` (`E`), `uECC_compute_public_key()` (`KG`), `uECC_sign()` (`S`), and `uECC_verify()` (`V`) (or total compiled-stack data space on PIC18).
 * Every **"Trade Code Size for Speed"** table begins with the **L1 baseline**; all subsequent rows report **ΔCode**, **ΔRAM**, and **ΔSpeed relative to L1** (toggled individually on L1, or for level-gated assembly stages, enabled over L1 with user-configurable macros held at their L1 values; where an option's impact changes once faster L2+ assembly is active, the L2+ marginal effect is noted in parentheses).

#### ARM Cortex-M4 (Thumb-2 / ARM32 with `UMAAL`) ####

Measured with `arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Os` in QEMU (`mps2-an386`). ARM32 targets with `UMAAL` (ARMv6+) share the same defaults.

**Trade Code Size for Speed** (single-curve `secp256r1`, `uECC_CONSTANT_TIME=0`, deltas relative to L1 baseline; cycles):

| Option | ΔCode | ΔRAM | ΔSpeed (vs. L1) | Levels Enabled |
| --- | ---: | ---: | --- | --- |
| **L1 baseline** | **6,612 B** | **848 B** | **5.25M E / 5.25M KG / 5.67M S / 6.47M V** | **L1** |
| Asm `mmod` + `mont_modn` + UMAAL `mult` + asm `modAdd/modSub` (Solinas) | +868 B | -24 B | -75.6% all | L2–L5 |
| + `uECC_P256_MONTGOMERY=1` & fused P256 field mult (replaces Solinas) | +824 B | -64 B | -81.7% all (vs. asm Solinas: -44 B, -25.2%) | L2–L5 |
| `uECC_P256_MONTGOMERY=1` (at L1, C Mont) | +548 B | -16 B | -17.3% all | L2–L5 |
| `uECC_SQUARE_FUNC=1` (at L1, C square) | +128 B | +16 B | -3.6% all (at L2+ UMAAL: +364 B, -2.6% all) | L3–L5 |
| `uECC_FIXED_BASE_COMB=1` (8-point comb) | +1,368 B | +112 B | -63.6% KG / -58.8% S (at L2+: -49.7% KG / -46.6% S) | L3–L5 |
| `uECC_FIXED_BASE_COMB=2` (16-point comb) | +2,164 B | +56 B | -70.7% KG / -65.4% S (at L2+: -57.4% KG / -53.8% S) | L5 |
| `uECC_VERIFY_METHOD=1` (JSF) | +620 B | +280 B | -15.1% V (at L2+: -9.6% V) | L4–L5 |
| `uECC_VERIFY_METHOD=2` (4-bit wNAF) | +800 B | +768 B | -20.0% V (at L2+: -14.9% V) | Manual |
| `uECC_SAFEGCD=1` (30-bit safegcd) | +836 B | 0 B | -0.4% E / -0.9% S / -1.2% V (at L2+: -2.7% E / -4.9% S / -5.7% V) | L4–L5 (L1+ if CT=1) |
| `uECC_MULT_WINDOW=3` (3-bit window) | +880 B | +352 B | -12.1% E/KG/S (at L2+ UMAAL `secp256r1`: +4.6% slower!) | Manual (L4 on `secp256k1`-only) |
| `uECC_MULT_WINDOW=4` (4-bit window) | +1,032 B | +728 B | -17.8% E/KG/S (at L2+ UMAAL `secp256r1`: +0.4% slower!) | Manual (L5 on `secp256k1`-only) |

**Cumulative Levels (L1–L5):**

| Level | `secp256r1` Code | RAM (Peak) | ECDH | KeyGen | Sign | Verify | All 5 Curves Code |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L1** | 6,612 B | 848 B | 5.25M | 5.25M | 5.67M | 6.47M | 9,052 B |
| **L2** | 7,436 B | 784 B | 958K | 957K | 1.02M | 1.30M | 12,104 B |
| **L3** | 9,136 B | 888 B | 935K | 471K | 538K | 1.27M | 15,984 B |
| **L4** | 10,588 B | 1,056 B | 909K | 447K | 489K | 1.07M | 17,412 B |
| **L5** | 11,376 B | 1,056 B | 909K | 376K | 418K | 1.07M | 19,868 B |

**Single-Curve / Multi-Curve Considerations:**
 * Single-word-size builds (all single curves except `secp160r1`, whose order `n` requires 6 words) enable unrolled `add`/`sub` + asm `rshift1` at **L1** (smaller and faster); multi-size builds defer them to **L2**.
 * Single-curve `secp256r1` enables fused `vli_field_mult_secp256r1` / `vli_field_square_secp256r1` at **L2–L5**. Multi-curve builds share one size-dispatched UMAAL `mult`/`square` kernel to avoid per-size duplication.
 * `secp160r1`-only builds keep `uECC_SQUARE_FUNC=0` at all levels (5x5 UMAAL `mult` and `square` have identical cycle counts).
 * `secp256k1`-only builds (`a = 0`, where Co-Z loses its `a = -3` advantage) automatically enable `uECC_MULT_WINDOW=3` at **L4** and `4` at **L5**; all `a = -3` and multi-curve builds keep `uECC_MULT_WINDOW=0`.
 * `uECC_SECP256K1_GLV=1` (manual, `secp256k1` `uECC_verify()`): +1,904 B code, +784 B RAM, -31.0% V with `uECC_VERIFY_METHOD=0/1`; +1,632 B code, +696 B RAM, -39.3% V with `uECC_VERIFY_METHOD=2`.

**Strictly a Win:**
 * Single-size unrolled `add`/`sub` + asm `rshift1` (at L1: `-36 B` code, `-25.6%` cycles on `secp256r1`).
 * `uECC_P256_MONTGOMERY=1` with L2+ asm `mmod` (`-44 B` code, `-40 B` RAM, `-25.2%` cycles vs. asm Solinas).
 * Fused `vli_field_mult`/`square_secp256r1` on `secp256r1`-only builds at L2+ (`-116 B` code, `-16 B` RAM, `-3.4%` cycles).

**Strictly a Loss:**
 * `uECC_SAFEGCD=2` (`+704 B`, `+196 B` RAM, `+0.2–0.4%` slower at `CT=0`; slower and more RAM than `uECC_SAFEGCD=1` — emits `#warning`).
 * `uECC_MULT_WINDOW=3` on `a = -3` curves at L2+ (`+888 B`, `+344 B` RAM, `+4.6%` slower ECDH on `secp256r1` — emits `#warning`).
 * `uECC_MULT_WINDOW=4` on `secp160r1`/`secp192r1`/`secp256r1` at L2+ (`+1,036 B`, `+712 B` RAM, `+0.4%` slower on `secp256r1` — emits `#warning`).
 * `uECC_SQUARE_FUNC=1` on `secp160r1`-only builds (`+332 B`, `0.0%` speedup — emits `#warning`).

#### ARM Cortex-M3 (Thumb-2 / ARM32 without `UMAAL`) ####

Measured with `arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -Os` in QEMU (`mps2-an385`). Without `UMAAL`, `mult` is ~1.5x slower than M4, making `uECC_SQUARE_FUNC=1` (`-8.6%`) and `uECC_MULT_WINDOW=3` (`-4.9%` at L5) profitable.

**Trade Code Size for Speed** (single-curve `secp256r1`, `uECC_CONSTANT_TIME=0`, deltas relative to L1 baseline; cycles):

| Option | ΔCode | ΔRAM | ΔSpeed (vs. L1) | Levels Enabled |
| --- | ---: | ---: | --- | --- |
| **L1 baseline** | **6,608 B** | **848 B** | **5.25M E / 5.25M KG / 5.67M S / 6.47M V** | **L1** |
| Asm `mmod` + `mont_modn` + unrolled `mult` + asm `modAdd/modSub` (Solinas) | +1,488 B | -24 B | -64.6% all | L2–L5 |
| + `uECC_P256_MONTGOMERY=1` & fused P256 field mult (replaces Solinas) | +1,344 B | -68 B | -72.4% all (vs. asm Solinas: -144 B, -22.2%) | L2–L5 |
| `uECC_P256_MONTGOMERY=1` (at L1, C Mont) | +548 B | -16 B | -17.3% all | L2–L5 |
| `uECC_SQUARE_FUNC=1` (at L1, C square) | +128 B | +16 B | -3.6% all (at L2+ unrolled asm: +600 B, -8.6% all) | L3–L5 |
| `uECC_FIXED_BASE_COMB=1` (8-point comb) | +1,368 B | +112 B | -63.6% KG / -58.8% S (at L2+: -55.4% KG / -53.1% S) | L3–L5 |
| `uECC_FIXED_BASE_COMB=2` (16-point comb) | +2,164 B | +56 B | -70.7% KG / -65.4% S (at L2+: -62.9% KG / -60.2% S) | L5 |
| `uECC_VERIFY_METHOD=1` (JSF) | +624 B | +280 B | -15.1% V (at L2+: -11.9% V) | L4–L5 |
| `uECC_VERIFY_METHOD=2` (4-bit wNAF) | +800 B | +768 B | -20.0% V (at L2+: -17.1% V) | Manual |
| `uECC_SAFEGCD=1` (30-bit safegcd) | +832 B | 0 B | -0.4% E / -0.9% S / -1.2% V (at L2+: -1.8% E / -3.3% S / -3.9% V) | L4–L5 (L1+ if CT=1) |
| `uECC_MULT_WINDOW=3` (3-bit window) | +880 B | +352 B | -12.1% E/KG/S (at L2+ non-UMAAL: -2.2% E; at L5 w/ SAFEGCD=1: -4.9% E) | L5 (L4 on `secp256k1`-only) |
| `uECC_MULT_WINDOW=4` (4-bit window) | +1,028 B | +728 B | -17.8% E/KG/S (at L2+ non-UMAAL: -7.0% E) | Manual (L5 on `secp256k1`-only) |

**Cumulative Levels (L1–L5):**

| Level | `secp256r1` Code | RAM (Peak) | ECDH | KeyGen | Sign | Verify | All 5 Curves Code |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L1** | 6,608 B | 848 B | 5.25M | 5.25M | 5.67M | 6.47M | 9,052 B |
| **L2** | 7,952 B | 780 B | 1.45M | 1.44M | 1.51M | 1.86M | 12,976 B |
| **L3** | 9,888 B | 888 B | 1.32M | 595K | 661K | 1.71M | 17,236 B |
| **L4** | 11,336 B | 1,052 B | 1.30M | 570K | 612K | 1.43M | 18,660 B |
| **L5** | 13,304 B | 1,148 B | 1.23M | 474K | 516K | 1.43M | 22,308 B |

**Single-Curve / Multi-Curve Considerations:**
 * Same single-size L1 unrolled `add`/`sub` + `rshift1`, single-curve fused P256 at L2+, and shared multi-size `mult`/`square` behavior as Cortex-M4.
 * `uECC_MULT_WINDOW` defaults to `3` at **L5** on `secp192r1`/`secp224r1`/`secp256r1` and multi-curve builds, `0` on `secp160r1`-only builds, and `3` (L4) / `4` (L5) on `secp256k1`-only builds.
 * `uECC_SQUARE_FUNC=1` wins on all 5 curves (including `secp160r1`) and is enabled at **L3–L5**.
 * `uECC_SECP256K1_GLV=1` (manual, `secp256k1` `uECC_verify()`): +1,908 B code, +784 B RAM, -33.5% V with `uECC_VERIFY_METHOD=0/1`; +1,632 B code, +696 B RAM, -41.5% V with `uECC_VERIFY_METHOD=2`.

**Strictly a Win:**
 * Single-size unrolled `add`/`sub` + asm `rshift1` (at L1: `-36 B` code, `-25.6%` cycles on `secp256r1`).
 * `uECC_P256_MONTGOMERY=1` with L2+ asm `mmod` (`-144 B` code, `-44 B` RAM, `-22.2%` cycles vs. asm Solinas).
 * Fused `vli_field_mult`/`square_secp256r1` on `secp256r1`-only builds at L2+.

**Strictly a Loss:**
 * `uECC_SAFEGCD=2` (`+700 B`, `+196 B` RAM, `+0.2–0.4%` slower at `CT=0`; slower and more RAM than `uECC_SAFEGCD=1` — emits `#warning`).
 * `uECC_MULT_WINDOW=3` on `secp160r1`-only builds at L2+ (larger and slower than Co-Z — emits `#warning`).

#### ARM Cortex-M0+ (Thumb-1) ####

Measured with `arm-none-eabi-gcc -mcpu=cortex-m0plus -mthumb -Os` in QEMU (`mps2-an385`). Requires `-fomit-frame-pointer` (automatic at `-O1`+).

**Trade Code Size for Speed** (single-curve `secp256r1`, `uECC_CONSTANT_TIME=0`, deltas relative to L1 baseline; cycles):

| Option | ΔCode | ΔRAM | ΔSpeed (vs. L1) | Levels Enabled |
| --- | ---: | ---: | --- | --- |
| **L1 baseline** | **6,688 B** | **820 B** | **9.45M E / 9.45M KG / 10.00M S / 11.49M V** | **L1** |
| Asm `mmod` + `mont_modn` (Solinas) | +428 B | -16 B | -8.9% E / -8.9% KG / -12.5% S / -10.4% V | L2–L5 |
| + `uECC_P256_MONTGOMERY=1` (replaces Solinas) | +624 B | -16 B | -13.3% E / -13.3% KG / -16.7% S / -14.7% V (vs. asm Solinas: +196 B, -4.9%) | L2–L5 |
| `uECC_SQUARE_FUNC=1` (row-loop Thumb-1 square) | +208 B | +24 B | -11.0% all | L2–L5 |
| Karatsuba Thumb-1 `mult` (+ L2 asm `mmod`/`mont_modn`) | +1,648 B | +120 B | -34.9% E / -34.9% KG / -37.1% S / -35.4% V (vs. L2 `mult`: +1,024 B, +136 B RAM, -24.9%) | L3–L5 |
| + Karatsuba Thumb-1 `square` (`uECC_SQUARE_FUNC=1` at L3+) | +2,396 B | +112 B | -42.5% all (vs. Karatsuba `mult` only: +748 B, -11.8%) | L3–L5 |
| `uECC_FIXED_BASE_COMB=1` (8-point comb) | +1,392 B | +128 B | -64.4% KG / -60.9% S | L4 |
| `uECC_FIXED_BASE_COMB=2` (16-point comb) | +2,156 B | +72 B | -71.6% KG / -67.6% S | L5 |
| `uECC_MULT_WINDOW=3` (3-bit window) | +876 B | +368 B | -12.9% E/KG/S | L4 |
| `uECC_MULT_WINDOW=4` (4-bit window) | +1,008 B | +720 B | -18.7% E/KG/S | L5 |
| `uECC_VERIFY_METHOD=1` (JSF) | +640 B | +272 B | -15.6% V | L4–L5 |
| `uECC_VERIFY_METHOD=2` (4-bit wNAF) | +840 B | +784 B | -20.5% V | Manual |

**Cumulative Levels (L1–L5):**

| Level | `secp256r1` Code | RAM (Peak) | ECDH | KeyGen | Sign | Verify | All 5 Curves Code |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L1** | 6,688 B | 820 B | 9.45M | 9.45M | 10.00M | 11.49M | 9,120 B |
| **L2** | 7,520 B | 796 B | 7.16M | 7.16M | 7.30M | 8.51M | 11,504 B |
| **L3** | 9,084 B | 932 B | 5.43M | 5.43M | 5.57M | 6.52M | 16,660 B |
| **L4** | 12,340 B | 1,300 B | 4.68M | 1.98M | 2.11M | 5.50M | 21,616 B |
| **L5** | 13,248 B | 1,532 B | 4.38M | 1.61M | 1.74M | 5.50M | 24,192 B |

**Single-Curve / Multi-Curve Considerations:**
 * Single-word-size builds enable unrolled `add`/`sub` + asm `rshift1` at **L1**; multi-size builds enable them at **L2**.
 * Row-loop `uECC_SQUARE_FUNC=1` at **L2** is size-generic (`+208 B` even with all 5 curves enabled!) and cuts cycles by `-11.0%` to `-12.6%`.
 * Karatsuba Thumb-1 `mult` + `square` at **L3** scales with the number of enabled word sizes (`+1.6 KB` single-curve vs. `+5.2 KB` across all 5 curves). `uECC_MULT_WINDOW=3/4` wins strongly on all 5 curves.
 * `uECC_SECP256K1_GLV=1` (manual, `secp256k1` `uECC_verify()`): +1,936 B code, +760 B RAM, -37.1% V with `uECC_VERIFY_METHOD=0/1`; +1,680 B code, +688 B RAM, -44.4% V with `uECC_VERIFY_METHOD=2`.

**Strictly a Win:**
 * Row-loop Thumb-1 `mult` (smaller and `-15.4%` faster than C `mult` — always active at L1–L2).
 * Single-size unrolled `add`/`sub` + asm `rshift1` (at L1: `-16 B` code, `-18.5%` cycles on `secp256r1`).

**Strictly a Loss:**
 * `uECC_SAFEGCD=1` (`+1,360 B`, `+124 B` RAM, `+0.7–1.5%` slower; worse than `uECC_SAFEGCD=2` even at `CT=1` — emits `#warning`).
 * `uECC_SAFEGCD=2` when `uECC_CONSTANT_TIME=0` (`+692 B`, `+224 B` RAM, `+0.1–0.2%` slower; use only for `CT=1` — emits `#warning`).
 * `uECC_thumb1_mul_word` when `uECC_CONSTANT_TIME=0` (`+48 B` for negligible gain; automatically gated on `CT=1`).

#### AVR (`ATmega2560`) ####

Measured with `avr-gcc -mmcu=atmega2560 -Os` in cycle-accurate AVR simulation. Requires `-O1` or higher.

**Trade Code Size for Speed** (single-curve `secp256r1`, `uECC_CONSTANT_TIME=0`, deltas relative to L1 baseline; cycles):

| Option | ΔCode | ΔRAM | ΔSpeed (vs. L1) | Levels Enabled |
| --- | ---: | ---: | --- | --- |
| **L1 baseline** | **13,386 B** | **948 B** | **74.00M E / 73.98M KG / 75.07M S / 88.04M V** | **L1** |
| Asm `mmod` (Solinas) | +1,162 B | -69 B | -20.1% all | L2–L5 |
| Asm `mmod` + `uECC_P256_MONTGOMERY=1` (replaces Solinas) | +984 B | -45 B | -21.4% all (vs. asm Solinas: -178 B, -1.6%) | L2–L5 |
| `uECC_SQUARE_FUNC=1` (looped asm square at L1–L2) | +198 B | 0 B | -6.9% all | L2, L4–L5 |
| 1-level Karatsuba `mult` (+ L2 asm `mmod`) | +4,292 B | +30 B | -65.7% all (vs. L2 `mult`: +3,308 B, -56.4%) | L3–L5 |
| + 1-level Karatsuba `square` (`uECC_SQUARE_FUNC=1` at L3+) | +6,678 B | +27 B | -68.8% all (vs. Karatsuba `mult`: +2,386 B, -9.0%) | L4–L5 |
| + Unrolled `add`/`sub` (on top of L3 Karatsuba `mult`) | +4,780 B | +30 B | -66.7% all (vs. L3: +488 B, -2.7%) | L4–L5 |
| + Unrolled `clear`/`set`/`rshift1` + asm `modAdd`/`modSub` | +6,884 B | +30 B | -67.3% all (vs. L4: +2,104 B, -2.1%) | L5 |
| `uECC_FIXED_BASE_COMB=1` (8-point comb) | +2,768 B | +97 B | -64.7% KG / -63.7% S | L4 |
| `uECC_FIXED_BASE_COMB=2` (16-point comb) | +4,002 B | +37 B | -71.8% KG / -70.8% S | L5 |
| `uECC_MULT_WINDOW=3` (3-bit window) | +2,002 B | +263 B | -13.1% E/KG/S | Manual |
| `uECC_MULT_WINDOW=4` (4-bit window) | +2,256 B | +637 B | -18.8% E/KG/S | L5 |
| `uECC_VERIFY_METHOD=1` (JSF) | +1,384 B | +182 B | -16.2% V | L5 |
| `uECC_VERIFY_METHOD=2` (4-bit wNAF) | +2,290 B | +703 B | -21.0% V | Manual |

**Cumulative Levels (L1–L5):**

| Level | `secp256r1` Code | RAM (Peak) | ECDH | KeyGen | Sign | Verify | All 5 Curves Code |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L1** | 13,386 B | 948 B | 74.00M | 73.98M | 75.07M | 88.04M | 16,688 B |
| **L2** | 14,568 B | 903 B | 53.02M | 53.01M | 54.09M | 63.10M | 21,584 B |
| **L3** | 17,678 B | 978 B | 25.36M | 25.35M | 26.44M | 31.28M | 32,970 B |
| **L4** | 23,288 B | 1,048 B | 22.40M | 8.71M | 9.72M | 27.66M | 47,492 B |
| **L5** | 30,886 B | 1,512 B | 18.02M | 6.75M | 7.53M | 22.14M | 57,034 B |

**Single-Curve / Multi-Curve Considerations:**
 * Notice `uECC_SQUARE_FUNC` is `1` at **L2** (cheap `+198 B` looped square, `-6.9%` cycles), `0` at **L3** (Karatsuba `square` adds `+2.4 KB` single-curve / `+7.3 KB` 5-curve, deferred to keep L3 compact), and `1` again at **L4–L5**.
 * Multi-curve builds grow significantly at **L3–L5** (`21.6 KB` at L2 → `33.0 KB` at L3 → `47.5 KB` at L4 → `57.0 KB` at L5) due to per-size Karatsuba kernels and comb tables (`+3.2 KB` / `+6.4 KB` for 5 curves).
 * At **L5**, `uECC_CONSTANT_TIME=1` adds `+1,664 B` code and `0 B` RAM with `+3.1%` E / `+1.7%` S / `+1.7%` V overhead (using assembly `uECC_SAFEGCD=2`).
 * `uECC_SECP256K1_GLV=1` (manual, `secp256k1` `uECC_verify()`): +4,066 B code, +694 B RAM, -36.6% V with `uECC_VERIFY_METHOD=0/1`; +4,484 B code, +655 B RAM, -43.5% V with `uECC_VERIFY_METHOD=2`.

**Strictly a Win:**
 * Looped asm `add`/`sub`/`mult` at L1 (smaller and much faster than C — always enabled at L1+).
 * `uECC_P256_MONTGOMERY=1` with L2+ asm `mmod` (`-178 B` code, `-1.6%` cycles vs. asm Solinas — enabled at L2–L5).

**Strictly a Loss:**
 * `uECC_SAFEGCD=1` (not supported on 8-bit `avr-gcc` — emits `#error`).
 * `uECC_P256_MONTGOMERY=1` at L1 (`+14,054 B`, `+183 B` RAM, `+43.0%` slower without asm `mmod` — emits `#warning`).
 * `uECC_SAFEGCD=2` when `uECC_CONSTANT_TIME=0` (`+1,492 B`, `+33 B` RAM for `-0.3%` E / `-0.7%` S; recommended only when `CT=1`).

#### MSP430 / MSP430X with Hardware Multiplier (`MPY32` / `MPY16`) ####

Measured with `msp430-elf-gcc -mmcu=msp430f5529 -Os` (`uECC_MSP430_HWMULT=32`, small memory model). Devices with 16-bit `MPY16` (`uECC_MSP430_HWMULT=16`) share the same optimization ladder.

**Trade Code Size for Speed** (single-curve `secp256r1`, `uECC_CONSTANT_TIME=0`, deltas relative to L1 baseline; cycles):

| Option | ΔCode | ΔRAM | ΔSpeed (vs. L1) | Levels Enabled |
| --- | ---: | ---: | --- | --- |
| **L1 baseline** | **8,818 B** | **682 B** | **28.08M E / 28.07M KG / 28.61M S / 33.45M V** | **L1** |
| Asm `mmod` + unrolled `add`/`sub`/`rshift1` + asm `modAdd`/`modSub` (Solinas) | +788 B | -22 B | -58.1% all | L2–L5 |
| + `uECC_P256_MONTGOMERY=1` (replaces Solinas) | +906 B | -26 B | -59.6% all (vs. asm Solinas: +118 B, -3.5%) | L2–L5 |
| + Unrolled MPY `mult` (on top of L2) | +3,000 B | -24 B | -65.9% all (vs. L2: +2,094 B, -15.7%) | L3–L5 |
| + Unrolled MPY `square` (`uECC_SQUARE_FUNC=1` at L3+) | +4,836 B | +6 B | -67.8% all (vs. unrolled `mult`: +1,836 B, -5.5%) | L5 |
| `uECC_FIXED_BASE_COMB=1` (8-point comb) | +1,816 B | +102 B | -64.0% KG / -62.8% S | L3–L4 |
| `uECC_FIXED_BASE_COMB=2` (16-point comb) | +2,542 B | +36 B | -71.1% KG / -69.8% S | L5 |
| `uECC_MULT_WINDOW=3` (3-bit window) | +1,158 B | +280 B | -12.5% E/KG/S | L4 |
| `uECC_MULT_WINDOW=4` (4-bit window) | +1,348 B | +662 B | -18.3% E/KG/S | L5 |
| `uECC_VERIFY_METHOD=1` (JSF) | +662 B | +228 B | -15.9% V | L4–L5 |
| `uECC_VERIFY_METHOD=2` (4-bit wNAF) | +970 B | +722 B | -20.6% V | Manual |

**Cumulative Levels (L1–L5):**

| Level | `secp256r1` Code | RAM (Peak) | ECDH | KeyGen | Sign | Verify | All 5 Curves Code |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L1** | 8,818 B | 682 B | 28.08M | 28.07M | 28.61M | 33.45M | 11,802 B |
| **L2** | 9,724 B | 656 B | 11.35M | 11.35M | 11.77M | 13.90M | 14,216 B |
| **L3** | 13,564 B | 764 B | 9.57M | 3.82M | 4.23M | 11.82M | 23,992 B |
| **L4** | 15,970 B | 986 B | 8.80M | 3.82M | 4.23M | 10.09M | 26,368 B |
| **L5** | 18,744 B | 1,276 B | 7.77M | 2.97M | 3.38M | 9.52M | 34,390 B |

**Single-Curve / Multi-Curve Considerations:**
 * **L3** is a deliberate low-RAM mid-tier (`764 B` peak RAM vs. `986 B` at L4 and `1,276 B` at L5), fitting comfortably on 1–2 KB RAM MSP430 parts while delivering `-65.9%` ECDH and `-86.4%` KeyGen.
 * Unrolled MPY `mult` (L3) and `square` (L5) are instantiated per enabled word size, accounting for most of the 5-curve growth (`14.2 KB` at L2 → `24.0 KB` at L3 → `34.4 KB` at L5).
 * With `uECC_MSP430_HWMULT=16` (`MPY16`), unrolled `mult` operates on 16-bit digits instead of 32-bit digits; the same L1–L5 ladder applies.
 * `uECC_SECP256K1_GLV=1` (manual, `secp256k1` `uECC_verify()`): +2,526 B code, +710 B RAM, -35.6% V with `uECC_VERIFY_METHOD=0/1`; +2,128 B code, +666 B RAM, -42.4% V with `uECC_VERIFY_METHOD=2`.

**Strictly a Win:**
 * Looped hardware-multiplier asm `mult` + `add`/`sub`/`rshift1` at L1 (always enabled at L1+).
 * L2 bundle (asm `mmod` + `P256_MONTGOMERY=1` + unrolled `add`/`sub`/`rshift1` + asm `modAdd`/`modSub`): only `+906 B` code, `-26 B` RAM, `-59.6%` cycles.

**Strictly a Loss:**
 * `uECC_SAFEGCD=1` (`+3,820 B`, `+136 B` RAM, `+1.2–2.9%` slower; worse than `uECC_SAFEGCD=2` even at `CT=1` — emits `#warning`).
 * `uECC_SAFEGCD=2` when `uECC_CONSTANT_TIME=0` (`+1.2–1.4 KB`, `+52–84 B` RAM, flat/slower at L2–L5; use only for `CT=1` — emits `#warning`).
 * `uECC_P256_MONTGOMERY=1` at L1 (`+3,814 B`, `+140 B` RAM, `+39.5%` slower without asm `mmod` — emits `#warning`).
 * `uECC_SQUARE_FUNC=1` at L1–L2 (`+28 B`, `0.0%` speedup — no separate looped hardware-multiplier square).

#### MSP430 / MSP430X Software Multiplication (`uECC_MSP430_HWMULT=0`) ####

Measured with `msp430-elf-gcc -mmcu=msp430f5529 -mhwmult=none -DuECC_MSP430_HWMULT=0 -Os`.

**Trade Code Size for Speed** (single-curve `secp256r1`, `uECC_CONSTANT_TIME=0`, deltas relative to L1 baseline; cycles):

| Option | ΔCode | ΔRAM | ΔSpeed (vs. L1) | Levels Enabled |
| --- | ---: | ---: | --- | --- |
| **L1 baseline** | **9,090 B** | **682 B** | **107.90M E / 107.89M KG / 108.64M S / 126.69M V** | **L1** |
| Asm `mmod` (Solinas) | +350 B | -20 B | -14.2% all | L2–L5 |
| Asm `mmod` + `uECC_P256_MONTGOMERY=1` (replaces Solinas) | +486 B | -24 B | -14.5% all (vs. asm Solinas: +136 B, -0.3%) | L2–L5 |
| `uECC_SQUARE_FUNC=1` (looped SW square at L1–L2) | +486 B | -2 B | -13.1% all | L2, L5 |
| + Unrolled `add`/`sub`/`rshift1` + Karatsuba SW `mult` | +2,638 B | +100 B | -50.9% all (vs. L2 asm `mmod`: +2,152 B, -42.6%) | L3–L5 |
| + Karatsuba SW `square` (`uECC_SQUARE_FUNC=1` at L3+) | +4,804 B | +98 B | -55.2% all (vs. Karatsuba `mult`: +2,166 B, -8.8%) | L5 |
| + Asm `modAdd`/`modSub` (on top of L3) | +2,796 B | +98 B | -51.1% all (vs. L3: +158 B, -0.5%) | L5 |
| `uECC_FIXED_BASE_COMB=1` (8-point comb) | +1,816 B | +102 B | -65.9% KG / -65.5% S | L4 |
| `uECC_FIXED_BASE_COMB=2` (16-point comb) | +2,542 B | +36 B | -73.0% KG / -72.5% S | L5 |
| `uECC_MULT_WINDOW=3` (3-bit window) | +1,158 B | +280 B | -14.8% E/KG/S | L4 |
| `uECC_MULT_WINDOW=4` (4-bit window) | +1,348 B | +662 B | -20.8% E/KG/S | L5 |
| `uECC_VERIFY_METHOD=1` (JSF) | +662 B | +228 B | -16.8% V | L4–L5 |
| `uECC_VERIFY_METHOD=2` (4-bit wNAF) | +962 B | +722 B | -21.7% V | Manual |

**Cumulative Levels (L1–L5):**

| Level | `secp256r1` Code | RAM (Peak) | ECDH | KeyGen | Sign | Verify | All 5 Curves Code |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L1** | 9,090 B | 682 B | 107.90M | 107.89M | 108.64M | 126.69M | 12,074 B |
| **L2** | 10,062 B | 658 B | 78.21M | 78.20M | 78.96M | 90.80M | 15,020 B |
| **L3** | 11,728 B | 782 B | 52.97M | 52.96M | 53.59M | 62.48M | 23,016 B |
| **L4** | 16,004 B | 1,108 B | 45.40M | 18.31M | 18.94M | 52.13M | 28,932 B |
| **L5** | 19,142 B | 1,366 B | 37.41M | 13.11M | 13.73M | 46.81M | 39,228 B |

**Single-Curve / Multi-Curve Considerations:**
 * Notice `uECC_SQUARE_FUNC` is `1` at **L2** (`+486 B` looped SW square, `-13.1%` cycles — shared across all curve sizes!), `0` at **L3–L4** (unrolled Karatsuba SW `square` adds `+2.2 KB` single-curve / `+6.1 KB` 5-curve), and `1` again at **L5**.
 * Because software multiplication dominates runtime, **L3** (`11.7 KB`, `782 B` RAM) gives `-50.9%` cycles across all operations before enabling RAM-heavier windowed/verify tables at **L4–L5**.
 * `uECC_SECP256K1_GLV=1` (manual, `secp256k1` `uECC_verify()`): +2,526 B code, +710 B RAM, -36.3% V with `uECC_VERIFY_METHOD=0/1`; +2,120 B code, +666 B RAM, -42.8% V with `uECC_VERIFY_METHOD=2`.

**Strictly a Win:**
 * Looped constant-time SW asm `mult` + `add`/`sub`/`rshift1` at L1 (always enabled at L1+).

**Strictly a Loss:**
 * `uECC_SAFEGCD=1` (`+4,564 B`, `+200 B` RAM, `+4.0–9.8%` slower — emits `#warning`).
 * `uECC_SAFEGCD=2` when `uECC_CONSTANT_TIME=0` (`+1,546 B`, `+72 B` RAM, `+1.3–3.3%` slower — emits `#warning`).
 * `uECC_P256_MONTGOMERY=1` at L1 (`+3,814 B`, `+140 B` RAM, `+10.4%` slower without asm `mmod` — emits `#warning`).

#### PIC18 (XC8) ####

Measured with Microchip XC8 v3.10 (`-mcpu=PIC18F57Q84 -O2`) in simulation. Code and RAM are total program and compiled-stack data space.

**Trade Code Size for Speed** (single-curve `secp256r1`, `uECC_CONSTANT_TIME=0`, deltas relative to L1 baseline; cycles):

| Option | ΔCode | ΔRAM | ΔSpeed (vs. L1) | Levels Enabled |
| --- | ---: | ---: | --- | --- |
| **L1 baseline** | **17,364 B** | **1,535 B** | **88.77M E / 88.78M KG / 90.57M S / 106.40M V** | **L1** |
| Asm `mmod` (Solinas) | +484 B | -91 B | -45.6% all | L2–L5 |
| Asm `mmod` + `uECC_P256_MONTGOMERY=1` (replaces Solinas) | +372 B | -27 B | -46.7% all (vs. asm Solinas: -112 B, -2.1%) | L2–L5 |
| `uECC_SQUARE_FUNC=1` (looped asm square at L1–L2) | +464 B | -12 B | -4.9% all | L2, L4–L5 |
| Karatsuba `kmult` (+ L2 asm `mmod`) | +5,638 B | +172 B | -68.2% all (vs. L2 `mult`: +5,266 B, -40.3%) | L3–L5 |
| + Karatsuba `ksquare` (`uECC_SQUARE_FUNC=1` at L3+) | +9,470 B | +172 B | -71.7% all (vs. `kmult`: +3,832 B, -11.1%) | L4–L5 |
| `uECC_FIXED_BASE_COMB=1` (8-point comb) | +3,126 B | -7 B | -64.0% KG / -62.7% S | L4 |
| `uECC_FIXED_BASE_COMB=2` (16-point comb) | +4,088 B | -1 B | -71.2% KG / -69.8% S | L5 |
| `uECC_MULT_WINDOW=3` (3-bit window) | +2,102 B | +228 B | -13.0% E/KG/S | Manual |
| `uECC_MULT_WINDOW=4` (4-bit window) | +2,378 B | +506 B | -18.7% E/KG/S | L5 |
| `uECC_VERIFY_METHOD=1` (JSF) | +1,648 B | +76 B | -16.2% V | L5 |
| `uECC_VERIFY_METHOD=2` (4-bit wNAF) | +2,232 B | +572 B | -21.0% V | Manual |

**Cumulative Levels (L1–L5):**

| Level | `secp256r1` Code | RAM (Peak) | ECDH | KeyGen | Sign | Verify | All 5 Curves Code |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L1** | 17,364 B | 1,535 B | 88.77M | 88.78M | 90.57M | 106.40M | 21,224 B |
| **L2** | 18,214 B | 1,508 B | 42.90M | 42.88M | 44.68M | 52.46M | 23,542 B |
| **L3** | 23,002 B | 1,707 B | 28.23M | 28.22M | 30.02M | 35.73M | 40,624 B |
| **L4** | 30,026 B | 1,842 B | 25.10M | 10.52M | 12.31M | 31.81M | 56,136 B |
| **L5** | 36,178 B | 2,279 B | 21.67M | 8.75M | 10.53M | 27.13M | 63,768 B |

**Single-Curve / Multi-Curve Considerations:**
 * Notice `uECC_SQUARE_FUNC` is `1` at **L2** (`+464 B` looped square, `-4.9%` cycles), `0` at **L3** (Karatsuba `ksquare` adds `+3.8 KB` single-curve / `+10.9 KB` 5-curve), and `1` again at **L4–L5**.
 * On `secp256k1`, L2 uses a compact looped asm reduction (saving ~2 KB vs. unrolled L3–L5).
 * Because XC8 overlays non-overlapping compiled-stack call frames, `uECC_FIXED_BASE_COMB=1/2` adds negligible net RAM on top of L1 (and `secp160r1` uses ~350 B less RAM than 256-bit curves). 5-curve L5 reaches `63.8 KB` program space.
 * `uECC_SECP256K1_GLV=1` (manual, `secp256k1` `uECC_verify()`): +5,416 B code, +598 B RAM, -36.7% V with `uECC_VERIFY_METHOD=0/1`; +4,612 B code, +478 B RAM, -43.7% V with `uECC_VERIFY_METHOD=2`.

**Strictly a Win:**
 * Looped asm `add`/`sub`/`rshift1`/`mult` at L1 (uses 8x8 hardware `MULWF` — always enabled at L1+).
 * `uECC_P256_MONTGOMERY=1` with L2+ asm `mmod` (`-112 B` code, `-2.1%` cycles vs. asm Solinas — enabled at L2–L5).

**Strictly a Loss:**
 * `uECC_SAFEGCD=1` (not supported on 8-bit PIC18 — emits `#error`).
 * `uECC_SAFEGCD=2` when `uECC_CONSTANT_TIME=0` (`+3,374 B`, `+83 B` RAM, `+0.1–0.3%` slower; use only for `CT=1` — emits `#warning`).
 * `uECC_P256_MONTGOMERY=1` at L1 (`+6,306 B`, `+288 B` RAM, `+24.7%` slower without asm `mmod` — emits `#warning`).

#### 16-bit PIC (PIC24 / dsPIC30 / dsPIC33, XC16) ####

Measured with Microchip XC16 v2.10 (`-mcpu=24FJ1024GB610 -O2`) in simulation. Program memory is reported in 24-bit instruction-byte units as shown by XC16's linker map.

**Trade Code Size for Speed** (single-curve `secp256r1`, `uECC_CONSTANT_TIME=0`, deltas relative to L1 baseline; cycles):

| Option | ΔCode | ΔRAM | ΔSpeed (vs. L1) | Levels Enabled |
| --- | ---: | ---: | --- | --- |
| **L1 baseline** | **13,383 B** | **1,078 B** | **16.40M E / 16.40M KG / 16.58M S / 19.42M V** | **L1** |
| Asm `mmod` (Solinas) | +408 B | -16 B | -38.7% all | L2–L5 |
| Asm `mmod` + `uECC_P256_MONTGOMERY=1` (replaces Solinas) | +780 B | -18 B | -39.9% all (vs. asm Solinas: +372 B, -2.1%) | L2–L5 |
| `uECC_SQUARE_FUNC=1` (looped asm square at L1–L2) | +243 B | 0 B | -2.3% all | L2, L4–L5 |
| + Unrolled `mult` + asm `modAdd`/`modSub` (on top of L2) | +5,454 B | -16 B | -60.4% all (vs. L2: +4,674 B, -34.0%) | L3–L5 |
| + Unrolled `square` (`uECC_SQUARE_FUNC=1` at L3+) | +7,986 B | -16 B | -64.4% all (vs. L3 `mult`: +2,532 B, -10.1%) | L4–L5 |
| `uECC_FIXED_BASE_COMB=1` (8-point comb) | +2,490 B | +104 B | -65.0% KG / -64.3% S | L4 |
| `uECC_FIXED_BASE_COMB=2` (16-point comb) | +3,621 B | +42 B | -72.1% KG / -71.3% S | L5 |
| `uECC_MULT_WINDOW=3` (3-bit window) | +1,725 B | +264 B | -13.5% E/KG/S | Manual |
| `uECC_MULT_WINDOW=4` (4-bit window) | +1,971 B | +648 B | -19.3% E/KG/S | L5 |
| `uECC_VERIFY_METHOD=1` (JSF) | +1,320 B | +202 B | -16.2% V | L5 |
| `uECC_VERIFY_METHOD=2` (4-bit wNAF) | +1,929 B | +710 B | -21.1% V | Manual |

**Cumulative Levels (L1–L5):**

| Level | `secp256r1` Code | RAM (Peak) | ECDH | KeyGen | Sign | Verify | All 5 Curves Code |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L1** | 13,383 B | 1,078 B | 16.40M | 16.40M | 16.58M | 19.42M | 17,163 B |
| **L2** | 14,406 B | 1,060 B | 9.47M | 9.47M | 9.65M | 11.29M | 19,773 B |
| **L3** | 18,837 B | 1,062 B | 6.50M | 6.50M | 6.67M | 7.88M | 32,613 B |
| **L4** | 23,490 B | 1,168 B | 5.84M | 2.16M | 2.32M | 7.05M | 44,292 B |
| **L5** | 28,575 B | 1,636 B | 4.81M | 1.76M | 1.92M | 5.97M | 51,588 B |

**Single-Curve / Multi-Curve Considerations:**
 * Notice `uECC_SQUARE_FUNC` is `1` at **L2** (`+243 B` looped square, `-2.3%` cycles), `0` at **L3** (unrolled `square` adds `+2.5 KB` single-curve / `+7.5 KB` 5-curve), and `1` again at **L4–L5**.
 * Unrolled `mult`/`square`/`modAdd`/`modSub` are instantiated per enabled word size (`19.8 KB` at L2 → `32.6 KB` at L3 → `44.3 KB` at L4 → `51.6 KB` at L5 for all 5 curves).
 * At **L1–L4**, peak RAM stays near `1.1–1.2 KB` (L5 jumps to `1,636 B` for `uECC_MULT_WINDOW=4`).
 * `uECC_SECP256K1_GLV=1` (manual, `secp256k1` `uECC_verify()`): +3,981 B code, +656 B RAM, -36.5% V with `uECC_VERIFY_METHOD=0/1`; +3,564 B code, +610 B RAM, -43.8% V with `uECC_VERIFY_METHOD=2`.

**Strictly a Win:**
 * Looped asm `add`/`sub`/`rshift1`/`mult` at L1 (uses 16x16 hardware `MUL.UU` — always enabled at L1+).

**Strictly a Loss:**
 * `uECC_SAFEGCD=1` (`+3,687 B`, `+170 B` RAM, `+0.9–2.1%` slower; worse than `uECC_SAFEGCD=2` even at `CT=1` — emits `#warning`).
 * `uECC_P256_MONTGOMERY=1` at L1 (`+2,400 B`, `+208 B` RAM; strictly larger, more RAM, and slower than L2 asm `mmod` — emits `#warning`).
 * `uECC_SAFEGCD=2` when `uECC_CONSTANT_TIME=0` (`+1,308 B`, `+82 B` RAM for only `-0.2%` E / `-0.5%` S; intended for `CT=1`).

#### dsPIC33A (32-bit DSC, XC-DSC) ####

Measured with Microchip XC-DSC v4.00 (`-mcpu=33AK128MC106 -O2`) in simulation. Constant-time asm `mmod` and `uECC_P256_MONTGOMERY=1` are enabled starting at **L1**.

**Trade Code Size for Speed** (single-curve `secp256r1`, `uECC_CONSTANT_TIME=0`, deltas relative to L1 baseline; cycles):

| Option | ΔCode | ΔRAM | ΔSpeed (vs. L1) | Levels Enabled |
| --- | ---: | ---: | --- | --- |
| **L1 baseline** | **17,784 B** | **1,232 B** | **3.33M E / 3.33M KG / 3.43M S / 4.04M V** | **L1** |
| Unrolled asm `mult` | +1,032 B | 0 B | -35.3% all | L2–L5 |
| + Unrolled asm `square` (`uECC_SQUARE_FUNC=1` at L2+) | +1,836 B | 0 B | -37.4% all (vs. L2 `mult`: +804 B, -3.3%) | L3–L5 |
| `uECC_FIXED_BASE_COMB=1` (8-point comb) | +3,104 B | +152 B | -62.3% KG / -60.6% S | L3–L4 |
| `uECC_FIXED_BASE_COMB=2` (16-point comb) | +3,928 B | 0 B | -69.5% KG / -67.5% S | L5 |
| `uECC_VERIFY_METHOD=1` (JSF) | +1,628 B | +228 B | -14.4% V | L4–L5 |
| `uECC_VERIFY_METHOD=2` (4-bit wNAF) | +1,836 B | +800 B | -19.3% V | Manual |
| `uECC_SAFEGCD=1` (30-bit safegcd) | +1,260 B | +96 B | -1.5% E / -2.7% S / -3.5% V | L4–L5 (L1+ if CT=1) |
| `uECC_MULT_WINDOW=3` (3-bit window) | +2,592 B | +376 B | -9.7% E/KG/S | Manual |
| `uECC_MULT_WINDOW=4` (4-bit window) | +2,836 B | +768 B | -15.0% E/KG/S | L5 |

**Cumulative Levels (L1–L5):**

| Level | `secp256r1` Code | RAM (Peak) | ECDH | KeyGen | Sign | Verify | All 5 Curves Code |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L1** | 17,784 B | 1,232 B | 3.33M | 3.33M | 3.43M | 4.04M | 23,784 B |
| **L2** | 18,816 B | 1,232 B | 2.16M | 2.15M | 2.25M | 2.67M | 26,608 B |
| **L3** | 22,716 B | 1,384 B | 2.08M | 833K | 931K | 2.58M | 34,388 B |
| **L4** | 25,604 B | 1,492 B | 2.04M | 785K | 838K | 2.10M | 37,200 B |
| **L5** | 30,064 B | 1,884 B | 1.74M | 638K | 692K | 2.10M | 42,544 B |

**Single-Curve / Multi-Curve Considerations:**
 * Unrolled `mult` (L2) and `square` (L3) are instantiated per enabled word size (`23.8 KB` at L1 → `26.6 KB` at L2 → `34.4 KB` at L3 for all 5 curves).
 * When `uECC_CONSTANT_TIME=1`, L2+ also enables unrolled constant-time `modAdd`/`modSub` (`+452 B`, `-3.5%` cycles vs. looped CT `modAdd`/`modSub`); at `CT=0`, the compiler's looped VT `modAdd`/`modSub` is faster and smaller.
 * `uECC_VERIFY_METHOD=2` (`+1,836 B`, `-19.3%` V) costs only `+208 B` more code than `VM=1` (`+1,628 B`, `-14.4%` V) at the cost of `+572 B` more stack RAM.
 * `uECC_SECP256K1_GLV=1` (manual, `secp256k1` `uECC_verify()`): +5,104 B code, +752 B RAM, -36.2% V with `uECC_VERIFY_METHOD=0/1`; +4,352 B code, +660 B RAM, -43.5% V with `uECC_VERIFY_METHOD=2`.

**Strictly a Win:**
 * Asm `mmod` at L1 (smaller and much faster than C `mmod` — always enabled at L1+).
 * `uECC_P256_MONTGOMERY=1` at L1 (only `+108 B` code, `0 B` RAM for `-14.0%` cycles vs. Solinas — enabled at L1–L5).

**Strictly a Loss:**
 * `uECC_SAFEGCD=2` (`+844 B`, `+288 B` RAM; slower and `+192 B` more RAM than `uECC_SAFEGCD=1` — emits `#warning`).
 * `uECC_SQUARE_FUNC=1` at L1 (`0 B`, `0%` — no separate looped square; unrolled square activates at L2+).

#### MIPS32 (PIC32MX / MZ / MK / MM, XC32) ####

Measured with Microchip XC32 v5.10 (`-mprocessor=32MX795F512L -O2`) using QEMU MIPS32 (`4KEc`) instruction counts. Constant-time asm `mmod` is enabled starting at **L1**.

**Trade Code Size for Speed** (single-curve `secp256r1`, `uECC_CONSTANT_TIME=0`, deltas relative to L1 baseline; instructions):

| Option | ΔCode | ΔRAM | ΔSpeed (vs. L1) | Levels Enabled |
| --- | ---: | ---: | --- | --- |
| **L1 baseline** | **15,916 B** | **888 B** | **4.97M E / 4.96M KG / 5.12M S / 6.01M V** | **L1** |
| `uECC_P256_MONTGOMERY=1` (asm Mont `mmod` vs. asm Solinas) | +668 B | 0 B | -5.0% all | L2–L5 |
| `uECC_SAFEGCD=1` (30-bit asm safegcd) | +1,040 B | +36 B | -2.0% E / -4.0% S / -5.2% V | L2–L5 (L1+ if CT=1) |
| Unrolled asm `mult` (+ `P256_MONTGOMERY=1`) | +3,764 B | +8 B | -42.0% all (vs. `P256_MONT` only: +3,096 B, -38.9%) | L2–L5 |
| + Unrolled asm `modAdd`/`modSub` (on top of L2 `mult`) | +4,912 B | +8 B | -47.2% E / -47.2% KG / -45.7% S / -44.5% V (vs. L2 `mult`: +1,148 B, -9.0%) | L3–L5 |
| + Unrolled asm `square` (`uECC_SQUARE_FUNC=1` at L2+) | +4,264 B | +104 B | -43.3% all (vs. L2 `mult`: +500 B, -2.3%) | L4–L5 |
| `uECC_FIXED_BASE_COMB=1` (8-point comb) | +2,756 B | +144 B | -62.5% KG / -60.7% S | L3–L4 |
| `uECC_FIXED_BASE_COMB=2` (16-point comb) | +3,772 B | +8 B | -69.6% KG / -67.5% S | L5 |
| `uECC_VERIFY_METHOD=1` (JSF) | +1,880 B | +280 B | -14.8% V | L4–L5 |
| `uECC_VERIFY_METHOD=2` (4-bit wNAF) | +2,372 B | +856 B | -19.5% V | Manual |
| `uECC_MULT_WINDOW=3` (3-bit window) | +2,324 B | +456 B | -10.3% E/KG/S | Manual |
| `uECC_MULT_WINDOW=4` (4-bit window) | +2,484 B | +840 B | -16.1% E/KG/S | L5 |

**Cumulative Levels (L1–L5):**

| Level | `secp256r1` Code | RAM (Peak) | ECDH | KeyGen | Sign | Verify | All 5 Curves Code |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L1** | 15,916 B | 888 B | 4.97M | 4.96M | 5.12M | 6.01M | 21,448 B |
| **L2** | 20,600 B | 924 B | 2.78M | 2.78M | 2.83M | 3.26M | 27,392 B |
| **L3** | 24,796 B | 1,116 B | 2.52M | 968K | 1.02M | 3.02M | 35,232 B |
| **L4** | 26,956 B | 1,272 B | 2.45M | 942K | 992K | 2.52M | 41,464 B |
| **L5** | 31,348 B | 1,704 B | 2.07M | 766K | 817K | 2.52M | 47,328 B |

**Single-Curve / Multi-Curve Considerations:**
 * Unrolled `mult` (L2), `modAdd`/`modSub` (L3), and `square` (L4) are instantiated per enabled word size (`21.4 KB` at L1 → `27.4 KB` at L2 → `35.2 KB` at L3 → `41.5 KB` at L4 → `47.3 KB` at L5 for all 5 curves). microMIPS (PIC32MM) code is ~25–30% smaller.
 * `uECC_SAFEGCD=1` uses scheduled constant-time MIPS assembly matrix updates (smaller and faster than C `SAFEGCD=1`), so it is enabled early at **L2**.
 * `uECC_SECP256K1_GLV=1` (manual, `secp256k1` `uECC_verify()`): +5,136 B code, +792 B RAM, -36.6% V with `uECC_VERIFY_METHOD=0/1`; +4,936 B code, +672 B RAM, -44.4% V with `uECC_VERIFY_METHOD=2`.

**Strictly a Win:**
 * Asm `mmod` at L1 (smaller and much faster than C `mmod` — always enabled at L1+).
 * Asm-accelerated `uECC_SAFEGCD=1` matrix updates (automatic whenever `uECC_SAFEGCD=1` is enabled).

**Strictly a Loss:**
 * `uECC_SAFEGCD=2` (`+704 B`, `+212 B` RAM; slower and `+176 B` more RAM than `uECC_SAFEGCD=1` — emits `#warning`).
 * `uECC_SQUARE_FUNC=1` at L1 (`0 B`, `0%` — no separate looped square; unrolled square activates at L2+).

#### x86-64 / Generic C (`uECC_x86_64`, `uECC_arm64`, `uECC_x86`, `uECC_arch_other`) ####

Measured with `gcc -O2` on x86-64 Linux (`uECC_WORD_SIZE=8`, minimum wall time over repeated runs). All generic C platforms share the same optimization defaults (except `uECC_SAFEGCD=1` requires `uECC_WORD_SIZE >= 4`).

**Trade Code Size for Speed** (single-curve `secp256r1`, `uECC_CONSTANT_TIME=0`, deltas relative to L1 baseline; us):

| Option | ΔCode | ΔRAM | ΔSpeed (vs. L1) | Levels Enabled |
| --- | ---: | ---: | --- | --- |
| **L1 baseline** | **19,520 B** | **1,472 B** | **285.0 us E / 284.9 us KG / 294.3 us S / 311.0 us V** | **L1** |
| `uECC_SQUARE_FUNC=1` (C squaring) | +720 B | +56 B | -4.1% all | L2–L5 |
| `uECC_SAFEGCD=1` (30-bit safegcd) | +696 B | 0 B | -2.4% E / -4.4% S / -4.5% V | L2–L5 (L1+ if CT=1) |
| `uECC_FIXED_BASE_COMB=1` (8-point comb) | +3,096 B | +128 B | -62.9% KG / -60.4% S | L3–L4 |
| `uECC_FIXED_BASE_COMB=2` (16-point comb) | +4,096 B | +64 B | -69.9% KG / -67.3% S | L5 |
| `uECC_MULT_WINDOW=3` (3-bit window) | +2,800 B | +416 B | -10.5% E/KG/S | L4 |
| `uECC_MULT_WINDOW=4` (4-bit window) | +3,008 B | +800 B | -16.7% E/KG/S | L5 |
| `uECC_VERIFY_METHOD=1` (JSF) | +1,943 B | +256 B | -14.6% V | L4 |
| `uECC_VERIFY_METHOD=2` (4-bit wNAF) | +2,880 B | +800 B | -22.9% V | L5 |

**Cumulative Levels (L1–L5):**

| Level | `secp256r1` Code | RAM (Peak) | ECDH | KeyGen | Sign | Verify | All 5 Curves Code |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L1** | 19,520 B | 1,472 B | 285.0 us | 284.9 us | 294.3 us | 311.0 us | 25,551 B |
| **L2** | 20,808 B | 1,528 B | 265.7 us | 265.2 us | 268.9 us | 279.7 us | 26,652 B |
| **L3** | 23,904 B | 1,612 B | 266.7 us | 94.7 us | 98.2 us | 280.9 us | 31,732 B |
| **L4** | 29,479 B | 1,888 B | 229.2 us | 95.6 us | 99.4 us | 234.2 us | 36,882 B |
| **L5** | 31,112 B | 2,320 B | 212.7 us | 77.2 us | 81.0 us | 214.8 us | 40,183 B |

**Single-Curve / Multi-Curve Considerations:**
 * All L2–L5 speedups on generic C come from algorithmic options (`uECC_SQUARE_FUNC`, `uECC_SAFEGCD`, `uECC_FIXED_BASE_COMB`, `uECC_MULT_WINDOW`, `uECC_VERIFY_METHOD`) — there is no architecture-specific assembly.
 * Multi-curve code growth is modest (`25.6 KB` at L1 → `40.2 KB` at L5 for all 5 curves), dominated by the per-curve comb tables (`+3.2 KB` at L3–L4, `+6.4 KB` at L5).
 * Generic C is the only platform family that enables `uECC_VERIFY_METHOD=2` (4-bit wNAF, `-22.9%` Verify) by default at **L5**, as RAM is abundant on host/application processors.
 * `uECC_SECP256K1_GLV=1` (manual, `secp256k1` `uECC_verify()`): +6,272 B code, +1,152 B RAM, -40.1% V with `uECC_VERIFY_METHOD=0/1`; +5,408 B code, +928 B RAM, -46.5% V with `uECC_VERIFY_METHOD=2`.

**Strictly a Win:**
 * `uECC_P256_MONTGOMERY=1` (`-352 B` smaller code, `+64 B` RAM, `-34.4%` time vs. C Solinas — enabled at L1–L5).

**Strictly a Loss:**
 * `uECC_SAFEGCD=2` (`+408 B`, `+40 B` RAM; slower and more RAM than `uECC_SAFEGCD=1` on 32/64-bit targets — emits `#warning`).
