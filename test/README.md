# micro-ecc Tests, Verification Scripts, Benchmarks & Simulators

This directory contains:

1. **Standalone C test programs** (`test_*.c`, `*_test_vectors.c`) for host or target execution.
2. **Auto-detecting Python verification & benchmark scripts** (`verify_compile.py`, `verify_runtime.py`, `verify_ct.py`, `bench.py`) backed by shared toolchain discovery (`toolchains.py`).
3. **Custom cycle-accurate simulators** in [`simulators/`](simulators/README.md) (`AVR`, `MSP430`/`MSP430X`, `PIC18`, `PIC24`/`dsPIC33`, `dsPIC33A`) and bare-metal/QEMU harnesses in `harness/` (`ARM Cortex-M`, `MIPS32`/`PIC32M`, `RISC-V RV32/RV64`).

Every Python script automatically detects which compilers, Microchip Device Family Packs (DFPs), and QEMU binaries are installed on your machine, builds any required bundled simulators on demand into a temporary cache directory, and runs only the available targets (printing a summary of skipped targets and what is needed to enable them).

---

## Quick Start

```bash
# Inspect which targets are detected on this machine
./test/verify_compile.py --list
./test/verify_runtime.py --list
./test/verify_ct.py --list
./test/bench.py --list

# Fast smoke tests across all detected toolchains
./test/verify_compile.py --quick
./test/verify_runtime.py --quick

# Full verification suites across all detected toolchains
./test/verify_compile.py
./test/verify_runtime.py
./test/verify_ct.py

# Benchmark the checked-out code across all detected targets (L1-L6, p256 & mc5)
./test/bench.py
```

---

## Script Reference

### `test/verify_compile.py` — Compile & Preprocessor-Diagnostic Matrix
Compiles `uECC.c` with strict warnings (`-Wall` on non-PIC18 targets, plus `-Wextra` and a strict `-std=c99 -Wall -Wextra -Wundef -Wconversion -Wsign-conversion` pass on host C compilers) across up to **26 targets** (`arm_m4`, `arm_m3`, `arm_m0`, `arm32_umaal`, `arm32_noumaal`, `avr_m2560`, `avr_m328p`, `avr_attiny84`, `msp430_mpy32`, `msp430_mpy32_large`, `msp430_mpy16`, `msp430_sw`, `pic18`, `pic24`, `dspic33ck`, `dspic33a`, `mips_mx`, `mips_mm`, `rv32`, `rv64`, `x64_gcc`, `x64_clang`, `x64_gxx`, `gen_w1`, `gen_w2`, `gen_w4`).

Checks:
* Optimization levels `L0..L6` on single-curve (`secp256r1`) and all-5-curve (`mc5`) builds.
* Individual curve builds and multi-curve subsets.
* Feature toggles (`uECC_CONSTANT_TIME=1`, `uECC_CACHE_SAFE=0/1`, `uECC_SUPPORT_COMPRESSED_POINT=0`, `uECC_SUPPORTS_ECDSA=0`, `uECC_SUPPORT_RECOVER_PUBKEY=1`, `uECC_SUPPORT_NORMALIZE_SIGNATURE=1`, `uECC_ENABLE_VLI_API=1`, `uECC_SUPPORTS_x25519=1`, `uECC_SUPPORTS_ed25519=1`, `uECC_SUPPORTS_SHA256=1`, `uECC_SUPPORTS_SHA512=1`, `uECC_SECP256K1_GLV=1`, `uECC_SECP256K1_GLV_ECDH=1`, `uECC_VERIFY_METHOD=0..3`).
* Manual algorithmic overrides (`uECC_P256_MONTGOMERY`, `uECC_SQUARE_FUNC`, `uECC_SAFEGCD`, `uECC_FIXED_BASE_COMB`, `uECC_MULT_WINDOW`, `uECC_X25519_COMB`, `uECC_SHA_COMPACT`) and platform overrides (`uECC_ARM_USE_UMAAL=0`, `uECC_MSP430_DISABLE_INTERRUPTS=0`, `uECC_PIC18_LOOP2=0`).
* All expected `#error` (59 explicit cases, 171 total checks including per-target override rejections) and `#warning` (54) preprocessor diagnostics.
* Static/codegen regression checks: constant-time multiply routing and barrier checks, AVR 384-bit Karatsuba stack safety on non-MUL cores, absence of `eijmp` on >128 KB flash AVR targets, inline-assembly early-clobber (`&`) constraint and Clang `-O2` codegen audits, ARMv4T/v5TE `UMULL` / interworking assembly checks, and multi-optimization Clang (`-O1`, `-O2`, `-O3`, `-Os`, `-Oz`) constant-time codegen checks (AArch64 SafeGCD normalization, ARM Thumb-1 branchless masks/`uECC_WORD_LT`, and ARM/RISC-V Clang builds).

Common flags: `--list`, `--arches a,b,...`, `--quick`, `-j N`.

### `test/verify_runtime.py` — Functional Runtime Verification
Compiles and executes functional tests (`make_key`, `compute_public_key`, `valid_public_key`, ECDH + known P-256 test vector, ECDSA Sign/Verify + tampered-hash rejection, point compression/decompression, and public VLI API when `uECC_ENABLE_VLI_API=1`) across up to **21 runnable targets** (host `gcc`/`clang`/`g++`, generic C `WORD_SIZE=1/2/4`, ARM Cortex-M0+/M3/M4 via `qemu-system-arm`, ARM32 via `qemu-arm`, AVR via `avr_full_sim`, MSP430/MSP430X via `msp430sim`, PIC18 via `pic18sim`, PIC24 via `pic24sim`, dsPIC33A via `pic33asim`, MIPS32 via `qemu-mipsel`, and RISC-V RV32/RV64 via `qemu-riscv32`/`qemu-riscv64`).

Also builds and runs the standalone C test programs on the host compiler: the 10 core suites (`public_key_test_vectors.c`, `ecdsa_test_vectors.c`, `test_ecdh.c`, `test_ecdsa.c`, `test_rfc6979.c`, `test_compute.c`, `test_compress.c`, `test_recovery.c`, `test_x25519.c`, `test_ed25519.c`) across `L0..L6` (or `L2, L6` with `--quick`) plus all-8-curve, `CT=1` (`L3..L6`), recovery, X25519, and Ed25519 (including external SHA-512 adapter) configurations, and `test_hash.c` / `test_point_add.c` / `test_rng_requirement.c` / `test_mmod_fast.c` / `test_pubkey_validation.c` / `test_vli_api.c` at `L0, L2, L6` (plus `uECC_SHA_COMPACT=0..3`, recoverable, and `uECC_RFC6979_CONFORMANT=0` variants for `test_hash.c`), plus `test_exact_buffers.c` (exact-size and 1-byte misaligned buffers), `test_vli_api.c` (including `uECC_CACHE_SAFE=0/1` M9 regression across word sizes), and `test_sign_r_mod_n.c` (ECDSA `r = x_R mod n` reduction and `r == 0` rejection across all 8 Weierstrass curves under `uECC_SUPPORT_RECOVER_PUBKEY=0/1`, `CT=0/1`, and `WORD_SIZE=1/2/4/8`) under ASan/UBSan (when supported by the host compiler).

Common flags: `--list`, `--arches a,b,...`, `--quick`, `--skip-upstream-tests`, `-j N`.

### `test/verify_ct.py` — Constant-Time 0-Spread Verification
Compiles `uECC.c` with `-DuECC_CONSTANT_TIME=1` on `secp256r1`, `secp256k1`, `secp384r1`, `brainpoolP256r1`, `brainpoolP384r1`, `x25519`, or `ed25519` (`--curve`) and measures exact 1-cycle / 1-instruction counts across 4 contrasting secret keys/nonces (including fixed-base comb `P == Q` collision scalars on Weierstrass curves) on **ECDH**, **KeyGen**, and **ECDSA Sign** (or **X25519** ECDH/KeyGen/make_key, or **Ed25519** KeyGen/Sign) across up to **20 cycle/instruction-accurate targets** (`arm_m4`, `arm_m3`, `arm_m0`, `arm_m4_clang`, `arm_m3_clang`, `arm_m0_clang`, `avr`, `msp430_mpy32`, `msp430_sw`, `pic18`, `pic24`, `dspic33a`, `mips`, `rv32`, `rv64`, `rv32_clang`, `rv64_clang`, `x64_gcc`, `x64_clang`, `aarch64_clang`) and **all supported common compiler optimization settings** (`-O0`, `-O1`, `-O2`, `-O3`, `-Os`, `-Oz` per toolchain). Fails if any target/level/optimization setting has a non-zero timing spread across the secret inputs.

Common flags: `--list`, `--arches a,b,...`, `--curve secp256r1|secp256k1|secp384r1|brainpoolP256r1|brainpoolP384r1|x25519|ed25519`, `--levels 1,2,3,4,5,6` (default), `--cc-opts all|default|O1,O2,...` (default: `all`), `-j N`.

### `test/bench.py` — Code Size, RAM/Stack & Speed Benchmarker
Benchmarks the **currently checked-out code** across up to **13 default targets** (`arm_m4`, `arm_m3`, `arm_m0`, `avr`, `msp430_mpy32`, `msp430_sw`, `pic18`, `pic24`, `dspic33a`, `mips`, `rv32`, `rv64`, `x64`) plus **2 optional target variants** (`msp430_mpy16`, `x64_adx` via `--include-variants` or `--arches`), measuring:
* Code size (`text` bytes, or full-image program space on PIC18/PIC24/dsPIC33A), static RAM (`data + bss`), and per-operation peak stack watermarks (`SE`/`SK`/`SS`/`SV`, except PIC18 which uses XC8's compiled stack reported directly in static data space).
* Execution speed for **Weierstrass** curves (`ECDH`, `KeyGen`, `Sign`, `Verify`; or `ECDH`/`KeyGen` with `p256_ecdh` / `uECC_SUPPORTS_ECDSA=0`), standalone **X25519** (`ECDH`, `KeyGen`), standalone **Ed25519** (`KeyGen`, `Sign(pk)`, `Verify` on a 32-byte message), and **`secp256k1` L6 GLV delta** (`k256_glv`) — reported in hardware cycles on AVR/MSP430/PIC18/PIC24/dsPIC33A, QEMU `-icount shift=0` instruction count on ARM Cortex-M, `qcount` instruction count on MIPS32 and RISC-V RV32/RV64, and idle-CPU wall-clock microseconds on `x64`/`x64_adx`.
* Code-size and total-time monotonicity across consecutive optimization levels (`L1..L6`; warns by default, exits non-zero with `--strict-monotonicity`).
* Ready-to-paste Markdown tables (`--markdown [FILE]`) matching `README.md` (size & speed overview) and `OPTIMIZATION.md` (§4B GLV delta, §5 per-architecture Weierstrass, §6 X25519, and §7 Ed25519), plus offline re-rendering from saved JSON (`--from-json FILE`).

Supported `--modes`: `p256`, `mc5`, `p256_ecdh`, `secp160r1`, `secp192r1`, `secp224r1`, `secp256r1`, `secp256k1`, `secp384r1`, `brainpoolP256r1`, `brainpoolP384r1`, `x25519`, `ed25519`, `k256_glv`.

Examples:
```bash
# Benchmark all default targets at L1-L6 (p256 and mc5) and emit README.md / OPTIMIZATION.md §5 tables
./test/bench.py --json bench.json --markdown tables.md

# Regenerate OPTIMIZATION.md §6 (X25519) & §7 (Ed25519) tables across all 15 targets (L0-L6)
./test/bench.py --include-variants --modes x25519,ed25519 --levels 0,1,2,3,4,5,6 --markdown c25519.md

# Regenerate OPTIMIZATION.md §4B secp256k1 GLV delta table at L6
./test/bench.py --modes k256_glv --markdown

# Re-render Markdown tables from a previously saved --json file without re-running benchmarks
./test/bench.py --from-json bench.json --markdown

# Benchmark 384-bit / Brainpool or all 5 default curves individually with constant-time enabled
./test/bench.py --arches arm_m4,avr,x64 --modes secp384r1,brainpoolP256r1,brainpoolP384r1 --levels 2,6 --markdown
./test/bench.py --modes p256 --all-curves --ct --levels 2,5
```

Common flags: `--list`, `--arches a,b,...`, `--include-variants`, `--levels 0..6`, `--modes ...`, `--all-curves`, `--ct`, `--extra-flag=...`, `--no-monotonicity-check`, `--strict-monotonicity`, `--json FILE`, `--from-json FILE`, `--markdown [FILE]`, `-j N`.

---

## Toolchain Detection & Environment Overrides

`test/toolchains.py` searches `PATH` and standard vendor installation paths (`/opt/microchip/...`, `~/ti/...`, `/opt/ti/...`, `~/.mchp_packs/...`, `~/microchip/packs`). Any non-standard installation can be pointed to via environment variables:

| Environment Variable | Purpose |
| --- | --- |
| `CC` / `UECC_HOST_CC` | Host C compiler (host tests, benchmarks, and auto-building simulators) |
| `UECC_GCC` | Host `gcc` binary (for `x64_gcc`) |
| `UECC_CLANG` | Host `clang` binary (for `x64_clang`) |
| `UECC_CXX` | Host C++ compiler (`g++` / `clang++`, for `x64_gxx`) |
| `UECC_ARM_BIN` | Directory containing `arm-none-eabi-gcc` and `arm-none-eabi-size` |
| `UECC_ARM_LINUX_CC` | ARM Linux cross-compiler (`arm-linux-gnueabi(hf)-gcc`) for `qemu-arm` tests |
| `UECC_AVR_BIN` | Directory containing `avr-gcc`, `avr-objcopy`, and `avr-size` |
| `UECC_MSP430_BIN` | Directory containing `msp430-elf-gcc` and `msp430-elf-size` |
| `UECC_MSP430_INC` | Directory containing TI MSP430 device headers (`msp430.h`) and linker scripts |
| `UECC_XC8` | Path to Microchip `xc8-cc` |
| `UECC_XC16` | Path to Microchip `xc16-gcc` |
| `UECC_XCDSC` | Path to Microchip `xc-dsc-gcc` |
| `UECC_XC32` | Path to Microchip `xc32-gcc` (uses sibling `xc32-size` and `xc32-nm`) |
| `UECC_MPLAB_PACKS` | Colon-separated search directories for Microchip DFP packs |
| `UECC_QEMU_SYSTEM_ARM` | Path to `qemu-system-arm` |
| `UECC_QEMU_ARM` | Path to `qemu-arm` |
| `UECC_QEMU_MIPSEL` | Path to `qemu-mipsel` |
| `UECC_RISCV_BIN` | Directory containing `riscv64-unknown-elf-gcc` (or `riscv32-unknown-elf-gcc`) |
| `UECC_QEMU_RISCV32` | Path to `qemu-riscv32` |
| `UECC_QEMU_RISCV64` | Path to `qemu-riscv64` |
| `UECC_QEMU_X86_64` | Path to `qemu-x86_64` (for `x64_gcc` / `x64_clang` CT verification) |
| `UECC_QEMU_AARCH64` | Path to `qemu-aarch64` (for `aarch64_clang` CT verification) |
| `UECC_LLD` | Path to `ld.lld` (for freestanding `aarch64_clang` CT verification) |
| `UECC_SIM_BUILD_DIR` | Build cache directory for auto-compiled simulators and `qcount` (default: `$TMPDIR/uecc_sim_build_<uid>`) |

If you explicitly pass `--arches <target>` for a target whose toolchain or emulator is missing, the script exits immediately with an explanation of what is missing. Without `--arches`, unavailable targets are skipped cleanly.

---

## Standalone C Tests

The standalone C tests can also be compiled and run directly with any C compiler:

```bash
cc -O2 -I. uECC.c test/public_key_test_vectors.c -o public_key_test_vectors && ./public_key_test_vectors
cc -O2 -I. uECC.c test/ecdsa_test_vectors.c -o ecdsa_test_vectors && ./ecdsa_test_vectors
cc -O2 -I. uECC.c test/test_ecdh.c -o test_ecdh && ./test_ecdh
cc -O2 -I. uECC.c test/test_ecdsa.c -o test_ecdsa && ./test_ecdsa
cc -O2 -I. uECC.c test/test_rfc6979.c -o test_rfc6979 && ./test_rfc6979
cc -O2 -I. uECC.c test/test_compute.c -o test_compute && ./test_compute
cc -O2 -I. uECC.c test/test_compress.c -o test_compress && ./test_compress
cc -O2 -I. -DuECC_SUPPORT_RECOVER_PUBKEY=1 -DuECC_SUPPORT_NORMALIZE_SIGNATURE=1 uECC.c test/test_recovery.c -o test_recovery && ./test_recovery
cc -O2 -I. -DuECC_SUPPORTS_x25519=1 uECC.c test/test_x25519.c -o test_x25519 && ./test_x25519
cc -O2 -I. -DuECC_SUPPORTS_ed25519=1 -DuECC_SUPPORT_ED25519_CONTEXT=1 uECC.c test/test_ed25519.c -o test_ed25519 && ./test_ed25519
cc -O2 -I. -DuECC_SUPPORTS_SHA256=1 -DuECC_SUPPORTS_SHA512=1 uECC.c test/test_hash.c -o test_hash && ./test_hash
cc -O2 -I. uECC.c test/test_rng_requirement.c -o test_rng_requirement && ./test_rng_requirement
cc -O2 -I. uECC.c test/test_pubkey_validation.c -o test_pubkey_validation && ./test_pubkey_validation
cc -O2 -I. -DuECC_ENABLE_VLI_API=1 uECC.c test/test_point_add.c -o test_point_add && ./test_point_add
cc -O2 -I. -DuECC_ENABLE_VLI_API=1 uECC.c test/test_mmod_fast.c -o test_mmod_fast && ./test_mmod_fast
cc -O1 -g -fsanitize=address,undefined -I. -DuECC_ENABLE_VLI_API=1 uECC.c test/test_vli_api.c -o test_vli_api && ./test_vli_api
cc -O1 -g -fsanitize=address,undefined -I. uECC.c test/test_exact_buffers.c -o test_exact_buffers && ./test_exact_buffers
cc -O1 -g -fsanitize=address,undefined -I. test/test_sign_r_mod_n.c -o test_sign_r_mod_n && ./test_sign_r_mod_n
```

---

## Simulators & Harnesses

* **`test/simulators/`**: Cycle-accurate C simulators for **AVR**, **MSP430/MSP430X**, **PIC18**, **PIC24/dsPIC33**, and **dsPIC33A**. See [`test/simulators/README.md`](simulators/README.md) for usage instructions, build targets, and full verification results against official datasheets, QEMU, `msp430-elf-run`, and Microchip MPLAB X `mdb`.
* **`test/harness/`**: Bare-metal linker scripts and helpers used by the ARM Cortex-M (`mps2.ld`) and MIPS32/PIC32M (`pic32_crt0.S`, `pic32_qemu.ld`), plus the QEMU 1-instruction counter (`qcount.c`) shared by MIPS32, RISC-V RV32/RV64, x86-64, and AArch64 test and benchmark scripts.
