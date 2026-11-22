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

I recommend just copying (or symlink) the uECC files into your project. Then just `#include "uECC.h"` to use the micro-ecc functions.

For use with Arduino, you can use the Library Manager to download micro-ecc (**Sketch**=>**Include Library**=>**Manage Libraries**). You can then use uECC just like any other Arduino library (uECC should show up in the **Sketch**=>**Import Library** submenu).

See uECC.h for documentation for each function.

### Optimization Levels ###

`uECC_OPTIMIZATION_LEVEL` (0 - 4, default 2) trades code size for speed. Each level produces code that is larger and faster than the level below it:

 * **0** - Smallest code. Uses generic (bit-by-bit) modular reduction for all arithmetic; unusably slow for most applications.
 * **1** - Adds curve-specific fast reductions written in C. On non-ARM platforms, also adds Montgomery multiplication for the ECDSA arithmetic mod n and, on 16-bit, 32-bit and 64-bit platforms, constant-time (safegcd) modular inversion. On ARM, level 1 favors code size: it keeps the generic mod n arithmetic and the binary extended Euclidean inversion, uses smaller (variable-time) C reductions, and on Thumb-1 uses a compact assembly multiply.
   * On MSP430 and MSP430X, adds assembly loops for addition, subtraction, right shift, multiplication and squaring (product scanning with the hardware multiplier, on 32-bit digits with MPY32, or constant-time software multiplication).
   * On PIC18, adds assembly loops for addition, subtraction, right shift, multiplication and squaring (product scanning with the 8x8 hardware multiplier).
   * On 16-bit PICs (PIC24 and dsPIC), adds assembly loops for addition, subtraction, right shift, multiplication and squaring (product scanning with the 16x16 hardware multiplier).
   * On MIPS32 (including PIC32MX, PIC32MZ, PIC32MK and PIC32MM), adds assembly loops for addition, subtraction, right shift and multiplication (product scanning with the HI/LO multiply-accumulate unit), and constant-time modular addition and subtraction.
   * On dsPIC33A, adds assembly loops for addition, subtraction, right shift and multiplication (product scanning with the single-cycle 32x32-bit multiplier), and constant-time modular addition and subtraction.
 * **2** - On AVR, adds unrolled assembly addition/subtraction and constant-time assembly reductions. On ARM, adds constant-time assembly reductions and Montgomery multiplication mod n; on Thumb-2 and ARM it also adds constant-time (safegcd) inversion and unrolled assembly addition/subtraction and right shift.
   * On MSP430, adds unrolled assembly addition, subtraction and right shift, and constant-time assembly reductions.
   * On PIC18, adds constant-time assembly reductions (looped for secp256k1, to save about 2 KB of code; unrolled at levels 3 and 4).
   * On 16-bit PICs, adds constant-time assembly reductions.
   * On MIPS32, adds constant-time assembly reductions.
   * On dsPIC33A, adds constant-time assembly reductions.
 * **3** - Adds unrolled assembly multiplication and squaring on AVR, Thumb-2 and ARM. On Thumb-1, adds unrolled assembly addition/subtraction and right shift.
   * On MSP430, adds assembly multiplication for each curve size: unrolled product scanning with the hardware multiplier (16-bit digits with MPY16; 32-bit digits with MPY32; squaring computes the cross products once), or Karatsuba multiplication with software multiplication.
   * On PIC18, adds assembly multiplication with a fully unrolled inner loop (squaring is unchanged).
   * On 16-bit PICs, adds fully unrolled assembly multiplication and squaring for each enabled curve size (about 11 KB more code than level 2 with all curves enabled, or 4 KB with one 256-bit curve; with `uECC_SQUARE_FUNC`, about 17.5 KB and 6.4 KB more). Level 4 is the same as level 3.
   * On MIPS32, adds fully unrolled assembly multiplication for each enabled curve size, also used for squaring (about 4 KB more code than level 2 with all curves enabled, or 3 KB with one 256-bit curve). Level 4 is the same as level 3.
   * On dsPIC33A, adds fully unrolled assembly multiplication, squaring (with `uECC_SQUARE_FUNC`) and modular addition/subtraction for each enabled curve size (about 4 KB more code than level 2 with all curves enabled). Level 4 is the same as level 3.
 * **4** - Adds size-specialized assembly multiplication and squaring. On Thumb-2 and ARM, also inlines addition/subtraction and uses fused constant-time modular addition/subtraction. On AVR, uses fully unrolled multi-level Karatsuba multiplication for 192 and 256-bit curves (instead of 1-level Karatsuba with a shared sub-multiply).
   * On MSP430 without a hardware multiplier, unrolls the software multiplication loops.
   * On PIC18, uses Karatsuba multiplication and squaring with fully unrolled half-size products for each enabled curve size (about 17 KB more code than level 3 with all curves enabled, or 6 KB with one 256-bit curve; about 4 KB more with `uECC_SQUARE_FUNC`).

### Compilation Notes ###

 * Should compile with any C/C++ compiler that supports stdint.h (this includes Visual Studio 2013).
 * If you want to change the defaults for any of the uECC compile-time options (such as `uECC_OPTIMIZATION_LEVEL`), you must change them in your Makefile or similar so that uECC.c is compiled with the desired values (ie, compile uECC.c with `-DuECC_OPTIMIZATION_LEVEL=3` or whatever).
 * `uECC_WORD_SIZE` (1, 2, 4 or 8 bytes) is set automatically based on the platform if not defined; 2 (16-bit words) is intended for 16-bit platforms.
 * `uECC_CONSTANT_TIME` (default 0) controls whether low-level primitives execute in constant time on secret data. When 0, high-level scalar multiplication remains constant-time, while low-level operations such as modular addition/subtraction and (on AVR, PIC18, Thumb-1, and ARM level 1) modular inversion use faster/smaller variable-time implementations. Define `uECC_CONSTANT_TIME=1` to make all operations on secret data (`uECC_shared_secret()`, `uECC_make_key()`, `uECC_compute_public_key()`, and the secret inputs of `uECC_sign()`) execute in constant time at optimization levels >= 1 on supported embedded architectures (ARM, AVR, MSP430, PIC18, PIC24/dsPIC, dsPIC33A, MIPS32).
 * `uECC_SAFEGCD` selects the modular inversion algorithm: 0 for the binary extended Euclidean algorithm (variable-time), 1 for constant-time safegcd with 30-bit limbs (needs a fast 32x32->64-bit multiply; not supported with avr-gcc), or 2 for constant-time safegcd with 14-bit limbs (only needs 16x16->32-bit multiplies; slower than 0 on AVR, PIC18, and Thumb-1, but constant-time). When `uECC_CONSTANT_TIME` is 0, the default is 1, except at optimization level 0, at level 1 on ARM, and on 8-bit platforms (AVR, PIC18) and Thumb-1, where it is 0, and with `uECC_WORD_SIZE` 2, where it is 2. When `uECC_CONSTANT_TIME` is 1 (at optimization levels >= 1), the default is 2 on 8-bit, 16-bit, and Thumb-1 platforms, and 1 on 32/64-bit platforms.
 * `uECC_FIXED_BASE_COMB` selects fixed-base signed comb precomputation for generator `G` (`uECC_make_key()`, `uECC_compute_public_key()`, and `uECC_sign()`): 0 disables the comb table (smallest code size), 1 uses an 8-point table (~320-512 B ROM per enabled curve, ~2.3-2.8x faster signing), and 2 uses a 16-point 2-table comb (~640-1024 B ROM per enabled curve, ~2.6-3.5x faster signing). The default is 0 at optimization levels 0-2, 1 at level 3, and 2 at level 4.
 * `uECC_MULT_WINDOW` selects the constant-time variable-base scalar multiplication algorithm used by `uECC_shared_secret()` (and by `uECC_make_key()`/`uECC_sign()` if `uECC_FIXED_BASE_COMB` is 0): 0 uses the Co-Z Montgomery ladder (smallest code and stack/RAM), 3 uses a 3-bit regular signed-digit windowed Jacobian method (`{3P, 5P, 7P}` in RAM, ~7-14% faster secp256r1 ECDH and ~14-20% faster secp256k1 ECDH, ~180-270 B more stack/RAM than 0), and 4 uses a 4-bit window (`{3P..15P}` in RAM, ~8-20% faster secp256r1 ECDH and ~18-28% faster secp256k1 ECDH, similar code size to 3, ~560-650 B more stack/RAM than 0). The default is 0 at optimization levels 0-2 and 3 at levels 3-4.
 * `uECC_VERIFY_METHOD` selects the multi-scalar multiplication method in `uECC_verify()`: 0 uses binary Shamir's trick (`{G, Q, G+Q}`, smallest code and stack/RAM), 1 uses Solinas Joint Sparse Form (`{G, Q, G+Q, G-Q}`, ~12-18% faster, ~0.6-1.8 KB more code, ~130-190 B more stack/RAM than 0), and 2 uses interleaved 4-bit wNAF (`{1,3,5,7}G` and `{1,3,5,7}Q`, ~17-24% faster, ~0.2-1.0 KB more code than 1, 0 ROM tables, ~500-600 B more stack/RAM than 0). The default is 0 at optimization levels 0-2 and 1 at levels 3-4.
 * `uECC_P256_MONTGOMERY` (default 1 at optimization levels >= 2, 0 at levels 0-1) uses constant-time 96-bit block Montgomery reduction (zero multiplies, single conditional subtraction of `p`) for `secp256r1` field arithmetic instead of Solinas reduction. All public APIs (including `uECC_vli.h`) remain in standard integer representation. Applies at optimization levels >= 1 (define `uECC_P256_MONTGOMERY=1` to enable at level 1, or `0` to keep Solinas reduction at levels >= 2).
 * `uECC_SECP256K1_GLV` (default 0) enables the secp256k1 GLV endomorphism in `uECC_verify()` when `uECC_SUPPORTS_secp256k1` is enabled, halving point doublings from 255 to 128 (~1.41-1.71x faster than method 0 with `uECC_VERIFY_METHOD` 0/1 via 2x JSF, or ~1.57-1.88x faster with `uECC_VERIFY_METHOD` 2 via 4x 4-bit wNAF; adds ~1.6-5.5 KB code depending on architecture, 192 B constants in ROM/PROGMEM, and ~800-1050 B more stack/RAM than method 0).
 * When compiling for a Thumb-1 platform, you must use the `-fomit-frame-pointer` GCC option (this is enabled by default when compiling with `-O1` or higher).
 * When compiling for an ARM/Thumb-2 platform with `uECC_OPTIMIZATION_LEVEL` >= 2, you must use the `-fomit-frame-pointer` GCC option (this is enabled by default when compiling with `-O1` or higher).
 * When compiling for AVR, you must have optimizations enabled (compile with `-O1` or higher).
 * On MSP430 (classic CPU and MSP430X, small and large memory models), `uECC_MSP430_HWMULT` selects the hardware multiplier (32 for MPY32, 16 for MPY16) or constant-time software multiplication (0). By default it is detected from the device header selected with `-mmcu` (0 if there is no device header, e.g. with only `-mcpu`); GCC's `-mhwmult` option does not affect it, so to avoid the hardware multiplier on a device that has one, define `uECC_MSP430_HWMULT=0`. The multiplier address (`uECC_MSP430_MPY_BASE`) also comes from the device header by default. `uECC_MSP430_DISABLE_INTERRUPTS` (default 1) disables interrupts while uECC uses the hardware multiplier. See uECC.h for details. When compiling the MSP430 assembly with clang, use `-fno-integrated-as` (clang's integrated MSP430 assembler rejects some valid instructions); clang does not support the MSP430X large memory model (`-mlarge`).
 * On MSP430, the uECC functions need the following amount of stack (peak over `uECC_make_key()`, `uECC_shared_secret()`, `uECC_sign()` and `uECC_verify()`, measured with msp430-elf-gcc 9.3 `-Os`; the largest enabled curve determines the usage):

   | | secp160r1 | 256-bit curves |
   |---|---|---|
   | MSP430 and MSP430X small model, levels 1-4 | 660 bytes | 770 bytes (800 bytes at levels 3 and 4 without a hardware multiplier) |
   | MSP430X large model (`-mlarge`), levels 1-4 | 760 bytes | 870 bytes (920 bytes at levels 3 and 4 without a hardware multiplier) |
   | Level 0 | 670 bytes (810 large) | 840 bytes (970 large) |

   Add the stack needed by your own code (including buffers passed to uECC) and by interrupt handlers. Devices with 512 bytes of RAM or less are too small.
 * PIC18 is supported with Microchip's XC8 compiler (tested with XC8 v3.10 at `-O2`, the highest level of its free edition, in simulation on PIC18F57Q84, PIC18F47K42 and PIC18F46K22) and is detected automatically. Notes:
   * Use XC8's default compiled stack or `-mstack=hybrid`. `-mstack=reentrant` is not supported (some uECC functions need more than the 128-byte limit for a reentrant stack frame).
   * Do not call uECC functions from interrupt handlers: XC8 does not know which registers the assembly uses, and the compiled stack is not reentrant.
   * As on AVR, modular inversion uses the variable-time binary extended Euclidean algorithm by default (`uECC_SAFEGCD` 0; the random initial Z value hides its timing when an RNG function is set). Define `uECC_SAFEGCD` as 2 for constant-time inversion: for secp256r1 at level 4, ECDH, signing and verification take 10%, 19% and 25% longer, with about 4.5 KB more code and 230 bytes more RAM.
   * Each uECC function copies the curve parameters to RAM (and the assembly only reads RAM), so with the VLI functions in uECC_vli.h, all `uECC_word_t` pointers must point to RAM.
   * XC8 v3.10 can place the local variables of a function that is called through a function pointer on top of the function's own parameters. uECC works around this for its own function pointers, but the RNG function passed to `uECC_set_rng()` is also called through a pointer, so keep it free of local variables (for example, make it call another function that does the work).
   * The uECC functions need the following amount of RAM, including their part of XC8's compiled stack and the RAM copy of the curve (peak over `uECC_make_key()`, `uECC_shared_secret()`, `uECC_sign()` and `uECC_verify()`; the largest value measured on a PIC18F57Q84 and a PIC18F46K22, with and without `uECC_SQUARE_FUNC`, since XC8's allocation varies a little), and code (PIC18F57Q84, without `uECC_SQUARE_FUNC`):

     | Level | secp160r1 only | secp256r1 only | All 5 curves |
     |---|---|---|---|
     | 0 | 810 B RAM, 13.8 KB code | 1190 B RAM, 13.8 KB code | 1220 B RAM, 15.3 KB code |
     | 1 | 800 B RAM, 14.9 KB code | 1150 B RAM, 15.5 KB code | 1180 B RAM, 19.4 KB code |
     | 2 | 800 B RAM, 14.8 KB code | 1060 B RAM, 16.0 KB code | 1090 B RAM, 20.8 KB code |
     | 3 | 800 B RAM, 15.1 KB code | 1060 B RAM, 16.5 KB code | 1090 B RAM, 23.2 KB code |
     | 4 | 960 B RAM, 17.8 KB code | 1230 B RAM, 22.3 KB code | 1260 B RAM, 40.0 KB code |

     Devices with less than 2 KB of RAM are too small for the 256-bit curves.
 * 16-bit PICs (PIC24F/H/E, dsPIC30F and dsPIC33F/E/C) are supported with Microchip's XC16 compiler (tested with XC16 v2.10 at `-O2`, the highest level of its free edition) and XC-DSC compiler (tested with XC-DSC v4.00, dsPIC33 only), and are detected automatically. dsPIC33A devices have a 32-bit core and use their own assembly code (see below). Tested in simulation on PIC24FJ1024GB610, PIC24HJ256GP610A, dsPIC33EP512MU810 and dsPIC33CK256MP508. Notes:
   * uECC reads the curve parameters through the compiler's default mapping of constant data into data space (program space visibility), like any other `const` data, so do not change the PSV/EDS page registers (PSVPAG or DSRPAG) while a uECC function runs (interrupt handlers that change them must restore them, as the compilers' `auto_psv` handlers do).
   * On devices with extended data space (more than about 30 KB of RAM, e.g. dsPIC33EP512MU810), XC16 and XC-DSC warn "Taking the address of ... may require an extended pointer" for uECC's local arrays. The warnings are harmless as long as the stack and the buffers passed to uECC are in the first 32 KB of RAM (the linker's default for the stack); compile with `-mno-eds-warn` to suppress them.
   * The uECC functions need the following amount of stack (peak over `uECC_make_key()`, `uECC_shared_secret()`, `uECC_sign()` and `uECC_verify()`, with or without `uECC_SQUARE_FUNC`; the largest enabled curve determines the usage; XC-DSC in parentheses) and code (XC16 on a PIC24FJ1024GB610, without `uECC_SQUARE_FUNC`; XC-DSC code is 5-10% larger). Static RAM is 2 bytes.

     | Level | secp160r1 only | secp256r1 only | All 5 curves |
     |---|---|---|---|
     | 0 | 720 (730) B stack, 11.3 KB code | 890 (910) B stack, 11.4 KB code | 890 (910) B stack, 14.1 KB code |
     | 1 | 700 (740) B stack, 13.1 KB code | 810 (860) B stack, 13.3 KB code | 810 (860) B stack, 17.1 KB code |
     | 2 | 700 (740) B stack, 13.0 KB code | 810 (860) B stack, 13.7 KB code | 810 (860) B stack, 18.5 KB code |
     | 3, 4 | 700 (740) B stack, 14.7 KB code | 810 (860) B stack, 17.7 KB code | 810 (860) B stack, 29.3 KB code |

     Add the stack needed by your own code (including buffers passed to uECC) and by interrupt handlers.
 * MIPS32 (release 1 to 5, with the HI/LO multiply unit; MIPS32 or microMIPS code, not MIPS16) is detected automatically and uses assembly code; this includes PIC32MX, PIC32MZ, PIC32MK and PIC32MM with Microchip's XC32 compiler (tested with XC32 v5.10 at `-O2`, the highest level of its free edition, in simulation). Notes:
   * On some MIPS cores (for example the M4K core of PIC32MX), multiplications finish sooner when an operand fits in 16 bits. The assembly code, and the multiplications that the C code does through hooks defined in asm_mips.inc, are scheduled so that their timing does not depend on the data; the generic C code of level 0 is still not constant time (XC32 compiles some of its carry computations to branches). The safegcd inversion with 30-bit limbs (`uECC_SAFEGCD` 1, the default) uses assembly matrix updates scheduled the same way, so both safegcd options are constant time on MIPS.
   * The uECC functions need about 1.0 KB of stack for secp160r1 and 1.1 KB for the 256-bit curves (1.3 KB at level 0), and 4 bytes of static RAM. With all curves enabled, the code is about 24 KB at levels 1 and 2 and 28 KB at levels 3 and 4 on PIC32MX (about 17 and 20 KB with microMIPS on PIC32MM).
 * dsPIC33A (dsPIC33AK, the 32-bit DSC core) is supported with Microchip's XC-DSC compiler (tested with XC-DSC v4.00 at `-O2`, `-O1` and `-Os`, in simulation on dsPIC33AK128MC106 and dsPIC33AK512MPS512) and is detected automatically; it uses its own assembly code (platform `uECC_dspic33a`, word size 4). Notes:
   * The assembly code doesn't use the DSP accumulators, and doesn't touch W14 (frame pointer) or W15. The 32x32-bit multiplier takes one cycle for any operands, and all branches depend only on the operand sizes. The generic C code of level 0 is not constant time (XC-DSC compiles some of its carry computations to branches).
   * The uECC functions need about 1.0 KB of stack. With all curves enabled, the code is about 24 KB at levels 1 and 2 and 28 KB at levels 3 and 4.
 * When building for Windows, you will need to link in the `advapi32.lib` system library.
