# micro-ecc Optimization Reference

This document covers the internal design of `uECC_OPTIMIZATION_LEVEL` (`0`–`6`, default `2`), every compile-time override macro in [optimization-levels.inc](optimization-levels.inc), high-RAM / opt-in trade-offs, full measured benchmarks across all supported target families, and intentionally unimplemented or removed optimizations (Section 8).

For general usage and a quick level overview, see [README.md](README.md).

---

## 1. Level Ladder Overview (`L0`–`L6`)

The `L0`–`L6` ladder was constructed from a global Pareto sweep (`%ΔCode / %Avg4Speed`) across all supported embedded, RISC-V, ARM64, and x86-64 targets in both single-curve (`secp256r1`) and all-5-curve (`mc5`) builds (verified with both `uECC_CONSTANT_TIME=0` and `uECC_CONSTANT_TIME=1`), subject to three design constraints:

1. **Monotonic size, speed, and RAM tiers:** Code size and overall speed improve strictly at every step `L1 -> L6` across all supported default targets. Peak RAM climbs smoothly across tiers.
2. **Curve-aware defaults (`uECC_MULTI_CURVE`, `uECC_ONLY_SECP*`):** Multi-curve builds defer large per-size unrolled multiplication (`L4 -> L5` on MSP430, PIC18, and PIC24), cap the default fixed-base comb at 32 points (64-point `t5T4` is single-curve `L6` only), keep `secp256k1` GLV opt-in on embedded targets, and cap `msp430_mpy16`/`msp430_sw` `mc5` `L6` at `uECC_VERIFY_G_WINDOW=4` so `uECC_CONSTANT_TIME=1` stays within MSP430F5529's 48 KB small-model ROM.
3. **Desktop maximum-speed L6:** On 64-bit desktop targets (`x86-64` and `ARM64`), `L1`–`L5` remain compact while `L6` prioritizes maximum throughput (desktop 0-doubling precomputed tables, `wG=8` verify tables, and AVX-512 IFMA parallel Weierstrass/Curve25519 engines on x86-64). Single-curve Weierstrass builds automatically specialize at compile time (`uECC_SINGLE_CURVE`), while all builds use direct `curve_id` dispatch for doubling/`x_side`/`mod_sqrt` so `--gc-sections` strips unused helpers and pull in zero `libc` `memset`/`memcpy` dependencies.

| Level | Role | RAM Tier | Typical `secp256r1` Speed vs. L1 |
| :---: | --- | --- | ---: |
| **L0** | Pure C generic bit-by-bit reduction (no assembly) | Low | `0.01x–0.04x` |
| **L1** | Minimal looped assembly + unified Montgomery L1 / point bytecode VM (`uECC_POINT_VM`) | Lowest | `1.0x` |
| **L2** *(default)* | Fast core assembly (`uECC_ASM_MMOD`), `P256_MONT` (except MSP430 SW), looped squaring, 0 comb tables | Low | `1.3x–7.3x` |
| **L3** | 8-point signed fixed-base comb (`t4T1`) + fast comb selection (+ fused P-256 on multi-curve ARM/RISC-V) | Low | `2.0x–11.8x` |
| **L4** | 16-point comb (`t4T2`), `SAFEGCD=1+VT` (32/64-bit), unrolled mult, wMOF verify (`VM=3` + comb reuse), x86-64 P-256 point asm + runtime CPUID dispatch | Low -> Medium | `2.9x–15.6x` |
| **L5** | 32-point comb (`t5T2`), wMOF verify (`VM=3`, `wG=4`, `wQ=4`), no-final-inversion (`uECC_ASM_MULT_UNROLL=1` enters here for `mc` MSP430/PIC18/PIC24) | Medium | `3.2x–17.3x` |
| **L6** | `MULT_WINDOW=4`, wMOF `wG=5` (desktop `wG=8` + 0-doubling tables + AVX-512 IFMA), unrolled squaring, 64-point comb (`t5T4`, `1c`), `secp256k1` GLV | High | `3.8x–19.2x` |

---

## 2. Compile-Time Macro Reference

Every macro below can be overridden with `-D<macro>=<value>` when compiling `uECC.c`. Most defaults live in [optimization-levels.inc](optimization-levels.inc) (top-level feature defaults live in [uECC.h](uECC.h), MSP430 multiplier defaults in [platform-specific.inc](platform-specific.inc), and x86-64 ADX defaults in `asm_x64.inc`).

### 2A. Assembly & Platform Backend Tier Macros

All `asm_*.inc`, `curve-specific.inc`, `modinv.inc`, and `uECC.c` checks are decoupled from `uECC_OPTIMIZATION_LEVEL` (beyond `== 0` vs. `>= 1`) via these macros:

| Macro | Values | Meaning & Default Policy |
| --- | --- | --- |
| `uECC_ASM_MMOD` | `0`, `1`, `2` | Fast reduction mod `p`: `0` = C reductions, `1` = constant-time asm reductions, `2` = larger unrolled `secp256k1` asm reduction (PIC18). |
| `uECC_MMOD_COMPACT` | `0`, `1` | When `uECC_ASM_MMOD == 0` and `uECC_CONSTANT_TIME == 0` on 32-bit targets, selects smaller variable-time C fast reductions (ARM L1). |
| `uECC_ASM_MULT_UNROLL` | `0`, `1` | Enables fully unrolled / Karatsuba assembly `mult` and `square` per enabled curve size instead of compact looped assembly. |
| `uECC_ASM_ADDSUB_UNROLL` | `0`, `1` | Enables unrolled assembly `add` / `sub` (and `rshift1` on ARM/MSP430; `modAdd`/`modSub` on PIC24) per enabled curve size. |
| `uECC_ASM_MODADDSUB` | `0`, `1` | Enables fused / unrolled assembly `modAdd` and `modSub` (ARM/Thumb-2, AVR/MSP430 with `ADDSUB_UNROLL`, MIPS, dsPIC33A with `MULT_UNROLL && CT=1`). |
| `uECC_ASM_384_OPT` | `0`, `1` | Enables 384-bit / Karatsuba-384 and wide assembly specializations. Default: `L2+` ARM, RV64, dsPIC33A (and RV32 with 384-bit); `L4+` RV32 Curve25519, MSP430 MPY16/SW, MIPS32; `L6` RV32; `0` elsewhere. |
| `uECC_AVR_UNROLL_MISC` | `0`, `1` | AVR: unrolled assembly `clear`, `set`, and `rshift1` (default `L >= 6`). |
| `uECC_S14_FAST` | `0`, `1` | `uECC_SAFEGCD == 2`: dynamically shrinks `f`/`g` length on 8/16-bit targets and uses a faster AVR inner loop (default `L >= 4`). |
| `uECC_MCU_WEIER_FUSED` | `0`, `1` | Fused MCU Weierstrass P-256/K-256 field kernels (`asm_msp430.inc`, `asm_mips.inc`, `asm_dspic33a.inc`). Default: MIPS32 (`1c L1+`, `mc L6`); dsPIC33A (`L1`, `k256`-only `L1+`, `1c L5+`); MSP430 MPY32 (`1c L1`, `mc L5+`); `0` elsewhere. |
| `uECC_MCU_SAFEGCD_ASM` | `0`, `1` | Native MCU SafeGCD inner-loop assembly on PIC24 (`s14`) and dsPIC33A (`s30`). Default: `L1+` on PIC24 and dsPIC33A. |
| `uECC_MCU_X25519_COMB_ASM` | `0`, `1` | Native MCU assembly for constant-time X25519/Ed25519 comb selection. Default: `L1+` PIC18/PIC24/dsPIC33A/AVR; `L3+` MSP430/MIPS32. |
| `uECC_EMBEDDED_INV_OPT` | `0`, `1` | Optimized embedded SafeGCD inner-loop & matrix-update assembly (ARM Thumb-1/Thumb-2, MIPS32, MSP430, PIC18, AVR). Default: `L2+` Thumb-1; `L4+` ARM32/Thumb-2; `L3+` MIPS32 (`L4+` c25519); `L6` MSP430 HW / PIC18 / AVR (`L4+`/`L5+` MSP430 SW); earlier when `CT=1` with Weierstrass. |
| `uECC_EMBEDDED_SHA_ASM` | `0`, `1` | Embedded assembly SHA-256/SHA-512 compression kernels. Default: `L1+` ARM32/Thumb-2 & PIC18; `L3+` MSP430; `L4+` Thumb-1 & AVR; `0` elsewhere. |
| `uECC_ARM_NEON` | `0`, `1` | Little-endian ARM32/Thumb-2 NEON (`__ARM_NEON`) comb/window scans and SHA-256/512 acceleration. Default: `L3+` Weierstrass and `L6` Curve25519 when `__ARM_NEON` is defined. |
| `uECC_ARM64_ASM` | `0`, `1` | Native AArch64 64-bit `mul`/`umulh`/`adds`/`adcs` assembly (`asm_arm64.inc`). Default: `L1+` on `uECC_arm64` (`WORD_SIZE=8`, GNU asm). |
| `uECC_ARM64_SAFEGCD62` | `0`, `1` | Native AArch64 62-bit SafeGCD modular inversion. Default: `L1+` on AArch64 when `uECC_ARM64_ASM` and `__int128` are available. |
| `uECC_ARM64_SHA_ASM` | `0`, `1` | Native AArch64 SHA-256/SHA-512 assembly (scalar + ARMv8 crypto extensions when `__ARM_FEATURE_SHA2`/`SHA512` are enabled). Default: `L3+` on AArch64. |
| `uECC_ARM64_DESKTOP_TABLES` | `0`, `1` | Desktop 0-doubling precomputed fixed-base tables on little-endian AArch64 (`asm_arm64_desktop.inc`). Default: `L6` on little-endian AArch64 with `uECC_ARM64_ASM=1`. |
| `uECC_RV_BITMANIP` | `0`, `1` | RISC-V `Zba`/`Zbb` bitmanip acceleration (`sh*add`, `ror`/`rev8`). Default: `L1+` on RISC-V when `__riscv_zba` or `__riscv_zbb` is defined. |
| `uECC_RV_CT_MODADDSUB` | `0`, `1` | Branchless RISC-V assembly `modAdd`/`modSub`. Default: `L2+` on RV64IM asm; `L6` on RV32IM asm. |
| `uECC_RV_SAFEGCD_ASM` | `0`, `1` | Native RISC-V assembly SafeGCD inner loops (`asm_riscv_safegcd.inc`). Default: `L4+` on RV32IM/RV64IM asm (or `L2+` when `CT=1` with Weierstrass). |
| `uECC_RVV` | `0`, `1` | RISC-V Vector (`__riscv_vector`) constant-time table scans and vectorized helpers (`asm_riscv_rvv.inc`). Default: `L2+` on RISC-V when `__riscv_vector` is defined. |
| `uECC_X64_ASM` | `0`, `1` | x86-64 inline assembly (`mulq`/`adcq`/`cmov`, plus `BMI2+ADX` `mulx`/`adcx`/`adox`) for VLI, Montgomery, and curve-specific field kernels (`asm_x64.inc`). Default: `L1+` on x86-64 (`WORD_SIZE=8`, GNU asm). |
| `uECC_X64_USE_ADX` | `0`, `1` | Static `BMI2+ADX` paths inside `uECC_X64_ASM`. Auto `1` when `uECC_X64_ASM=1` and `__BMI2__ && __ADX__`. |
| `uECC_X64_SAFEGCD62` | `0`, `1` | Native x86-64 62-bit SafeGCD modular inversion (baseline and ADX+BMI2). Default: `L1+` on x86-64 when `uECC_X64_ASM` or `uECC_X25519_X64_ASM` and `__int128` are available. |
| `uECC_X64_P256_POINT_ASM` | `0`, `1` | Register-resident all-ASM x86-64 `secp256r1` point operations and single-dispatch fused loops (`asm_x64_p256_point.inc`). Default: `L4+` on x86-64. |
| `uECC_X64_SHA512_OPT` | `0`, `1` | Interleaved AVX2+BMI2 SHA-512 compression (rolling 4xYMM schedule overlapped with `rorx` rounds, eliminating the 640 B `W[80]` stack array). Default: `L4+` on x86-64. |
| `uECC_X64_FRONTIER_OPT` | `0`, `1` | x86-64 frontier optimizations: vectorized desktop 4x64->5x51/10x25.5 Niels conversion & ZMM CT scanners, ADX+BMI2 Pornin CT SafeGCD62, and X25519 `CLAMP_TAIL` ladder specialization. Default: `L5+` on x86-64. |
| `uECC_X64_DESKTOP_TABLES` | `0`, `1` | Desktop 0-doubling precomputed fixed-base tables (`w=7` Weierstrass, `w=6` Ed25519/X25519 with 8-way ZMM IFMA). Default: `L6` on x86-64. |
| `uECC_X64_IFMA_WEIERSTRASS` | `0`, `1` | AVX-512 IFMA (`vpmadd52luq`/`vpmadd52huq`) parallel Montgomery Weierstrass engines (`8x52` P-384/Brainpool-384, `5x52` P-256/Brainpool-256; `asm_x64_ifma_weier.inc`). Default: `L6` on x86-64. |
| `uECC_X64_RUNTIME_DISPATCH` | `0`, `1` | Runtime CPUID dispatch for x86-64 `BMI2+ADX`, `AVX2`, `AVX-512 IFMA`, and `SHA-NI` kernels inside a single portable binary. Default: `L4+` on x86-64 with GCC >= 6 or Clang. |

### 2B. Algorithmic, Table & Helper Macros

| Macro | Values | Meaning & Default Policy |
| --- | --- | --- |
| `uECC_UNIFIED_MONT_L1` | `0`, `1` | At `L1`, routes all enabled Weierstrass curves through shared generic Montgomery reduction (`uECC_vli_mont_redc`) instead of per-curve Solinas reductions to minimize ROM size. Default: `1` at `L1` on ARM/RISC-V (except UMAAL `brainpoolP256r1`-only) and multi-curve x86-64/ARM64/MSP430/MIPS32/AVR; `0` otherwise. |
| `uECC_POINT_VM` | `0`, `1` | Compact bytecode VM for Jacobian/Co-Z/Edwards point formulas to shrink Flash at low/mid tiers. Default: `L1..L5` Thumb-1 Weierstrass; `L1..L2/L3` MSP430/MIPS/dsPIC33A/AVR; `L1` elsewhere (`0` at `L0` and X25519-only on MIPS/desktop). |
| `uECC_LOW_RAM_CT` | `0`, `1` | In-place constant-time modular reduction and inversion workspace reuse (`vli_cadd_masked`, in-place `fe25519_canonical`, reduced Ed25519/SafeGCD stack). Default: `L1..L5` x86-64; `L1+` AArch64/ARM32/Thumb-2/RISC-V; `L1+` Thumb-1 (c25519) & other embedded targets (c25519 or `CT=1`); `0` at `L0`. |
| `uECC_P256_MONTGOMERY` | `0`, `1` | Constant-time Montgomery reduction for `secp256r1`. Public APIs stay in standard representation. Default `1` at `L >= 1` on dsPIC33A/RV64IM(C)/generic C, `L >= 5` (`1c`) / `L >= 6` (`mc`) on MSP430 SW, `L >= 2` elsewhere. |
| `uECC_USE_MONT_REDC` | `0`, `1` | Constant-time generic Montgomery reduction (`uECC_vli_mont_redc`, plus fused CIOS `uECC_vli_mont_mult` on ARM UMAAL 256-bit, x86-64/ARM64 asm 256-bit, and 64-bit `__int128`). Auto `1` at `L >= 1` whenever Brainpool or `uECC_UNIFIED_MONT_L1` is active (0 bytes when disabled). |
| `uECC_SQUARE_FUNC` | `0`, `1` | Dedicated squaring routine. On AVR, MSP430 SW, PIC18, and PIC24, looped squaring is enabled at `L2+`, temporarily disabled when unrolled multiplication first enters, and re-enabled (unrolled) one level higher. Kept `0` on ARM UMAAL `secp160r1`-only builds. |
| `uECC_SAFEGCD` | `0`, `1`, `2` | Modular inversion: `0` = binary extended Euclidean (VT), `1` = 30-bit-limb (or 62-bit asm on x86-64/ARM64) safegcd (`#error` on AVR/PIC18, and on Thumb-1/MSP430/PIC24 when `CT=1`), `2` = 14-bit-limb safegcd (8/16-bit & Thumb-1). Forced to `1` or `2` when `CT=1` at `L >= 1` with Weierstrass or `uECC_ENABLE_VLI_API=1`. |
| `uECC_SAFEGCD_VT` | `0`, `1` | Variable-time early-exit `divsteps_var` for public-data inversions (Verify, window normalization) and RNG-blinded Weierstrass inversions when `CT=0`. Unblinded secret inversions always stay strictly constant-time (`#error` if forced on standalone X25519). |
| `uECC_SAFEGCD_OPT` | `0`, `1` | Alternative branchless SafeGCD inner-step micro-optimization (0 B extra RAM, strictly CT). Default: `1` on AArch64 standalone Curve25519 at `L6`; `0` elsewhere. |
| `uECC_SAFEGCD_MONT_DIRECT` | `0`, `1` | Computes Montgomery-domain inverse directly in SafeGCD without extra Montgomery conversions/pre-reductions. Default: `L1+` on x86-64 and AArch64 when `uECC_SAFEGCD != 0`. |
| `uECC_FIXED_BASE_COMB` | `0`, `1`, `2`, `3` | Signed fixed-base comb for generator `G`: `0` = off, `1` = 1 table, `2` = 2 tables, `3` = 4 tables (`2^(c-1)` tables). |
| `uECC_COMB_TEETH` | `4`, `5` | Teeth per comb table: `4` = 8 pts/table (`512 B` per 256-bit table, `1–2` tables), `5` = 16 pts/table (`1024 B`, `2` or `4` tables). |
| `uECC_RCB_COMB_ENDGAME` | `0`, `1` | Uses complete Renes-Costello-Batina (RCB) projective addition in the comb endgame instead of branchless doubling-collision fallback. Default: `1` at `L6` or when `uECC_FIXED_BASE_COMB >= 3`. |
| `uECC_COMB_SELECT_FAST` | `0`, `2` | Constant-time comb table scan: `0` = portable C loop, `2` = inline assembly scan. |
| `uECC_COMB_PROGMEM` | qualifier/attribute | Section/storage qualifier applied to precomputed comb, verify, SHA, and VM lookup tables (`PROGMEM` on AVR; empty by default elsewhere, overridable via `-DuECC_COMB_PROGMEM=...` on non-AVR targets to place tables in SRAM/TCM; see §4C). |
| `uECC_COMPACT_TABLES` | `0`, `1` | Compact shared/compressed representation for multi-curve comb & verify ROM tables. Default: `L5` on x86-64/AArch64; `L1+` on all other targets; `0` at `L0`. |
| `uECC_MULT_WINDOW` | `0`, `4`, `5` | Constant-time variable-base scalar mult (`uECC_shared_secret()`): `0` = Hamburg complete Co-Z Montgomery ladder, `4` = 4-bit signed window (`{3P..15P}`), `5` = 5-bit signed window (`{3P..31P}`). Kept `0` on ARM32/Thumb-2 `secp160r1`-only and PIC18 384-bit builds. |
| `uECC_CACHE_SAFE` | `0`, `1` | Eliminates secret-dependent memory-access / pointer-swapping patterns for cached CPUs (`uECC_PTR_SWAP=0`, `uECC_X25519_PTR_SWAP=0`, fixed-address masked copy in `uECC_vli_mmod()`). Default: `1` on x86-64/ARM64, `0` on embedded targets (`#error` if `uECC_CACHE_SAFE=1` is combined with `uECC_PTR_SWAP=1` or `uECC_X25519_PTR_SWAP=1`). |
| `uECC_PTR_SWAP` | `0`, `1` | Constant-time pointer XOR swaps in the Weierstrass Co-Z ladder and `regularize_k()` instead of word-level `ct_cswap()`. Defaults to `!uECC_CACHE_SAFE`. |
| `uECC_VERIFY_METHOD` | `0`, `3` | `uECC_verify()` multi-scalar mult: `0` = binary Shamir, `3` = interleaved left-to-right wMOF. |
| `uECC_VERIFY_NO_GPQ` | `0`, `1` | Omits the precomputed `G + Q` sum in binary Shamir verify (`uECC_VERIFY_METHOD == 0`) to save ROM/RAM at minimal levels. Default: `L1..L3` on PIC18 (Weierstrass); `L1` elsewhere. |
| `uECC_VERIFY_COMB_REUSE` | `0`, `1` | Reuses the existing fixed-base comb table during `uECC_verify()` / `uECC_ed25519_verify()` with 0 extra ROM tables. Auto-selected per target on mid/high tiers where comb reuse beats separate `verify_G` tables. |
| `uECC_VERIFY_G_WINDOW` | `4`..`8` | `G` ROM table width for `uECC_VERIFY_METHOD=3`. Default `4` at `L <= 5` (and `L6` on `msp430_mpy16`/`msp430_sw mc`), `5` at `L6` on embedded, `5` at `L4` / `8` at `L5+` on x86-64/ARM64. |
| `uECC_VERIFY_Q_WINDOW` | `3`..`5` | `Q` RAM table width for `uECC_VERIFY_METHOD=3`. Default `4` (`3` on PIC18 with 384-bit curves). |
| `uECC_VERIFY_NO_FINAL_INV` | `0`, `1` | Checks Jacobian `X == r*Z^2` (or `(r+n)*Z^2`) mod `p` directly in `uECC_verify()`, avoiding the final `1/Z` inversion. |
| `uECC_VERIFY_RECOVERABLE_HALFSIZE` | `0`, `1` | Half-size (~128-bit) lattice-reduced verification for `uECC_verify_recoverable*()` using existing fixed-base tables. Default: `L4+` AArch64; `L5+` x86-64; `L6` ARM, RISC-V, MIPS32, and `1c` MSP430. |
| `uECC_MODSQRT_ADDCHAIN` | `0`, `1` | Curve-specific short addition chains for `mod_sqrt` (point decompression / recovery). Default: `L1+` PIC18; `L2+` PIC24/dsPIC33A/AVR; `L4+` x86-64/AArch64; `1c L5+` MSP430/MIPS32. |
| `uECC_MODN_MULT` | `0`, `2` | Montgomery mult mod `n`: `0` = word-serial C, `2` = full-width via `uECC_vli_mult()` with precomputed `1/n mod R`. |
| `uECC_ARM_P256_FUSED`, `_MULTICURVE` | `0`, `1` | Fused `secp256r1` Montgomery mult/square on ARM32/Thumb-2 (`L2+` `1c`, `L3+` `mc`). |
| `uECC_ARM_SECP256K1_FUSED` | `0`, `1` | Stackless ARM Cortex-M4 `UMAAL` fused `secp256k1` mult/square with inline Crandall reduction (`L2+` `1c`, `L5+` `mc`). |
| `uECC_RV32_P256_FUSED`, `uECC_RV64_P256_FUSED` (+ `_MULTICURVE`) | `0`, `1` | Zero-stack RISC-V CIOS fused `secp256r1` Montgomery multiply/square (`L2+` `1c`, `L3+` `mc`). |
| `uECC_SECP256K1_GLV`, `uECC_SECP256K1_GLV_ECDH` | `0`, `1` | `secp256k1` GLV endomorphism in `uECC_verify()` (auto `L6` when `uECC_ONLY_SECP256K1` or x86-64/ARM64) and CT `uECC_shared_secret()` (auto `L6` when `uECC_ONLY_SECP256K1` or x86-64). |
| `uECC_PIC18_ASM_ISZERO` | `0`, `1` | Enables PIC18 assembly `vli_isZero` (default `L >= 2`). |
| `uECC_DBL_3M5S`, `uECC_SELW_TREE` | `0`, `1` | Low-level point-formula / selection selectors auto-tuned per target. |
| `uECC_X25519_ASM_FE`, `_HELPERS`, `_ADDSUB`, `_FUSED_MUL` | `0`, `1` | Tiered constant-time mod `2^255 - 19` assembly kernels for X25519/Ed25519 across all embedded & RISC-V targets. |
| `uECC_X25519_X64_ASM`, `uECC_X25519_X64_ADX` | `0`, `1` | x86-64 baseline (`L1+`) and `BMI2+ADX` (`__BMI2__ && __ADX__`) X25519/Ed25519 field kernels. |
| `uECC_X25519_CLAMP_TAIL`, `uECC_X25519_PTR_SWAP` | `0`, `1` | RFC 7748 clamped-bit ladder specialization (`L5+`) and CT pointer XOR swaps (`!uECC_CACHE_SAFE`, `L2+` / `L3+` PIC18). |
| `uECC_X25519_COMB` | `0`, `1`, `2`, `3`, `6` | Shared X25519/Ed25519 signed Niels fixed-base comb: `0` = off (`L0–L2`), `1` = `t4T1` (`L3`), `2` = `t4T2` (`L4`), `3` = `t4T4` (`L5` & `mc L6`), `6` = `t5T4` (`1c L6` & desktop `L5+`). |
| `uECC_C25519_COMB_ODD` | `0`, `1` | Stores only odd-index points / compact odd-multiple comb encoding for Curve25519 fixed-base tables. Default: `L5+` on PIC18; `L3+` elsewhere. |
| `uECC_X25519_USE_SAFEGCD` | `0`, `1` | Uses constant-time `uECC_vli_modInv()` (`SAFEGCD=1/2`) instead of Fermat addition chain for X25519/Ed25519 final inversion. |
| `uECC_SC25519_FOLD` | `0`, `1` | Fast folded Barrett/Montgomery scalar mod-`L` reduction for Ed25519. Default: `L1+` x86-64/ARM64/ARM; `L4+` RISC-V asm and MSP430 MPY32. |
| `uECC_ED25519_VERIFY_WB`, `uECC_ED25519_VERIFY_WA` | `2,4,5,6,8` / `2..4` | Ed25519 wMOF verification ROM `B` table width (`wB`) and stack `-A` table width (`wA`). |
| `uECC_ED25519_HALFSIZE_VERIFY` | `0`, `1` | Half-size (~128-bit) cofactorless lattice-reduced Ed25519 verification (~128 doublings, 0 inversions). Default: `L4+` x86-64; `L5+` AArch64; `L6` ARM, RISC-V, MSP430, MIPS32. |
| `uECC_ED25519_FAST_SUBGROUP` | `0`, `1` | Fast torsion-free prime-order subgroup check in `uECC_ed25519_public_key_to_x25519()` via 3 Jacobi symbols & 0 inversions. Default: `L2+` PIC/AVR; `L3+` x86-64/AArch64/MSP430/MIPS32/C; `L5+` ARM/RISC-V. |
| `uECC_SHA_COMPACT` | `0`, `1`, `2`, `3` | Built-in SHA-256/SHA-512 compactness: `0` = fast native (`64-bit`, `32-bit L3+`, `PIC24 L4+`); `1` = 8-bit compact (`AVR` & `PIC18` all levels); `2` = 16-bit compact with branchless MSP430 asm (`MSP430` all levels, `PIC24 L0–L3`); `3` = 32-bit compact (`32-bit L0–L2`). |
| `uECC_SHA_OPT` | `0`, `1` | Extra SHA-256/SHA-512 speed optimizations (word-unrolled schedules / target helpers). Default: `L1+` ARM & RV64; `L3+` MIPS32 & dsPIC33A; `L4+` x86-64, AArch64, RV32, PIC18, PIC24. |
| `uECC_MAX_WORDS` | `>= uECC_REQUIRED_MAX_WORDS` | Maximum VLI word count (auto-computed from enabled curves; `#error` if manually set smaller than `uECC_REQUIRED_MAX_WORDS`). |
| `uECC_SUPPORTS_*`, `uECC_ED25519_BUILTIN_SHA512`, `uECC_SUPPORT_ED25519_CONTEXT` | `0`, `1` | Top-level curve, ECDSA, SHA-256/512, X25519, Ed25519, and `Ed25519ctx`/`Ed25519ph` feature gates (`uECC.h`). |

### 2C. Compile-Time Diagnostics

All compilers emit `#error` for invalid, contradictory, or insecure settings (verified across **86 explicit error cases / 251 total checks** in `test/verify_compile.py`):
- **Boolean & enum range checks:** All 39+ boolean flags (including `uECC_CONSTANT_TIME`, `uECC_BRANCHLESS_CARRY`, `uECC_ARM_USE_UMAAL`, `SUPPORTS_INT128`, `uECC_X64_USE_ADX`, `uECC_PIC18_LOOP2`, `uECC_MODN_RDE`, `uECC_MODN_COPY`, and all feature/backend switches) must be `0` or `1`; `uECC_VLI_NATIVE_LITTLE_ENDIAN` nonzero is rejected; `uECC_PLATFORM` must be `0..14`; `uECC_WORD_SIZE` in `{1,2,4,8}`; `uECC_OPTIMIZATION_LEVEL` in `0..6`; `uECC_NUM_CURVES >= 1`; `uECC_RNG_MAX_TRIES > 0`; `uECC_MAX_WORDS >= uECC_REQUIRED_MAX_WORDS`; `uECC_ASM_MMOD` & `uECC_SAFEGCD` in `0..2`; `uECC_FIXED_BASE_COMB` in `0..3`; `uECC_COMB_TEETH` in `{4,5}` (removed `t4T4` and `t5T1` rejected); `uECC_COMB_SELECT_FAST` in `{0,2}`; `uECC_MULT_WINDOW` in `{0,4,5}`; `uECC_VERIFY_METHOD` in `{0,3}`; `uECC_VERIFY_G_WINDOW` in `4..8`; `uECC_VERIFY_Q_WINDOW` in `3..5`; `uECC_MODN_MULT` in `{0,2}`; `uECC_X25519_COMB` in `{0,1,2,3,6}`; `uECC_ED25519_VERIFY_WB` in `{2,4,5,6}` (plus `8` on 64-bit); `uECC_ED25519_VERIFY_WA` in `2..4`; `uECC_SHA_COMPACT` in `0..3`; `uECC_SHA512_CTX_SIZE > 0` with external SHA-512; and `uECC_MSP430_HWMULT` in `{0,16,32}` (must not exceed `<msp430.h>` hardware capability, and `uECC_MSP430_MPY_BASE` must be non-negative and even).
- **Constant-time & cache-safety violations:** With `uECC_CONSTANT_TIME=1`: `uECC_OPTIMIZATION_LEVEL=0`, `uECC_MMOD_COMPACT=1`, `uECC_BRANCHLESS_CARRY=0`, `uECC_SAFEGCD=0` (with Weierstrass or `uECC_ENABLE_VLI_API=1`), `uECC_SAFEGCD=1` on Thumb-1 / MSP430 / PIC24 (`int64_t` 30-bit limbs are variable-time on 16-bit / Thumb-1 targets), `uECC_P256_MONTGOMERY=1` without assembly reduction (`!uECC_ASM_MMOD && !uECC_MCU_WEIER_FUSED`) on MSP430, `uECC_SHA_COMPACT=0` or `3` with built-in SHA-512 on MSP430, and M-less RISC-V without GNU/Clang inline assembly (`!defined(__riscv_mul) && !uECC_IS_RISCV_NOMUL_ASM`). With `uECC_CACHE_SAFE=1`: `uECC_PTR_SWAP=1` or `uECC_X25519_PTR_SWAP=1`.
- **Incompatible / platform-unsupported combinations:** `uECC_SUPPORTS_ECDSA=0` with `uECC_SUPPORT_RECOVER_PUBKEY=1` or `uECC_SUPPORT_NORMALIZE_SIGNATURE=1`; `uECC_USE_MONT_REDC=0` with Brainpool Montgomery or `uECC_UNIFIED_MONT_L1=1`; `secp256r1` with `uECC_COMB_TEETH=5` or `uECC_VERIFY_METHOD=3` (without comb reuse) while `uECC_P256_MONTGOMERY=0`; `uECC_SAFEGCD=1` on AVR/PIC18; `uECC_X25519_USE_SAFEGCD=1` with `uECC_SAFEGCD=0`; `uECC_SAFEGCD_VT=1` on standalone X25519; `uECC_SECP256K1_GLV=1` with `uECC_VERIFY_METHOD=0`; `uECC_SECP256K1_GLV_ECDH=1` with `uECC_MULT_WINDOW=0`; platform-specific backend macros (`uECC_X64_*`, `uECC_X25519_X64_*`, `uECC_ARM64_*`, `uECC_ARM_NEON`, `uECC_RVV`, `uECC_RV_CT_MODADDSUB`, `uECC_RV_SAFEGCD_ASM`, `uECC_RV_BITMANIP`, `uECC_ARM_USE_UMAAL`) forced on unsupported targets/ISAs or at `L0`; and PIC18 256-byte RAM bank overflows (`uECC_MULT_WINDOW=5`, `uECC_MULT_WINDOW=4` with 384-bit curves, or `uECC_VERIFY_Q_WINDOW=5` / `>= 4` on 384-bit curves).

Non-MSVC builds additionally emit `#warning` for empirically verified **strictly-lossy** combinations (**51 warning checks** in `test/verify_compile.py`):
- **Modular inversion:** `uECC_SAFEGCD=2` on 32/64-bit non-Thumb-1 targets; `uECC_SAFEGCD=1` on Thumb-1/MSP430/PIC24 (when `CT=0`); `uECC_SAFEGCD=2` with `CT=0 && !uECC_SAFEGCD_VT` on Weierstrass Thumb-1 (without `EMBEDDED_INV_OPT`)/MSP430/PIC18; `uECC_ARM64_SAFEGCD62=0` on ARM64; `uECC_MCU_SAFEGCD_ASM=0` on PIC24 (`SAFEGCD=2`) and dsPIC33A (`SAFEGCD=1`).
- **Weierstrass field & tables:** `uECC_P256_MONTGOMERY=1` without `uECC_ASM_MMOD` on AVR/MSP430/PIC18/PIC24; `uECC_P256_MONTGOMERY=0` for standalone `secp256r1` on ARM/Thumb-2 (with fused P-256), dsPIC33A, and x86-64 (`uECC_X64_ASM=1`); `uECC_X64_ASM=0` on x86-64 and `uECC_ARM64_ASM=0` on ARM64 for standalone `secp256r1`; `uECC_SQUARE_FUNC=1` on ARM UMAAL `secp160r1`-only; and `uECC_COMPACT_TABLES=0` on multi-curve `< 64-bit` builds with `FIXED_BASE_COMB`.
- **Curve25519/Ed25519 & SHA:** `uECC_X25519_FUSED_MUL=0` for standalone Curve25519 on ARM/Thumb-2 (`MULT_UNROLL=1`); `uECC_X25519_ASM_FE=0` for standalone X25519 on PIC18; `uECC_X25519_X64_ASM=0` for Ed25519 on x86-64; `uECC_MCU_X25519_COMB_ASM=0` on AVR/PIC18/dsPIC33A/MSP430/MIPS; `uECC_SC25519_FOLD=0` for Ed25519 on 64-bit targets; `uECC_C25519_COMB_ODD=0` on x86-64 (non-desktop-tables); `uECC_EMBEDDED_SHA_ASM=0` for SHA-512 on ARM32/Thumb-2 (without NEON); lossy `uECC_SHA_COMPACT` values (`0/3` on AVR and PIC18; `1` on 32/64-bit and 16-bit SHA-512; `2` on AVR/PIC18 SHA-512, 64-bit, and 32-bit non-dsPIC33A; `3` on non-x64-asm 64-bit and MSP430 `CT=0` SHA-512-only); and `uECC_ED25519_VERIFY_WB=2` with `uECC_ED25519_VERIFY_WA>=3` (when `B` odd table is used) on AVR, PIC18, dsPIC33A, MIPS, and x86-64.

---

## 3. Per-Architecture Feature Matrix (`L1`–`L6`)

Incremental additions at each level (`1c` = single-curve build, `mc` = multi-curve build; at `L6`, `uECC_ONLY_SECP256K1` additionally enables `uECC_SECP256K1_GLV=1` with `wG=4` and `uECC_SECP256K1_GLV_ECDH=1`, and x86-64/ARM64 enable GLV at `L6` in multi-curve builds too):

| Target | L1 | L2 *(default)* | L3 | L4 | L5 | L6 *(max)* |
| --- | --- | --- | --- | --- | --- | --- |
| **ARM Cortex-M4** *(UMAAL)* | Compact L1 asm, `UNIFIED_MONT_L1`, `POINT_VM`, `LOW_RAM_CT` | `ASM_MMOD=1`, `MULT_UNROLL`, `MODADDSUB`, `P256_MONT`, `ASM_384_OPT` (+ fused P-256/K-256 if `1c`) | `t4T1` (8pt), `SEL=2` (**mc:** + `P256_FUSED_MC`, `MODN=2`) | `SQ=1`, `t4T2` (16pt), `GCD=1+VT`, `EMBEDDED_INV_OPT`, `VERIFY_COMB_REUSE` | **1c:** `t5T2` (32pt), `VM=3` (G4,Q4), `NFI=1`<br>**mc:** `K256_FUSED`, `VM=3` (G4,Q4), `NFI=1` | **1c:** `MODN=2`, `t5T4` (64pt), `MW=4`, `wG=5`, `RCB_ENDGAME`<br>**mc:** `t5T2` (32pt), `MW=4`, `wG=5` |
| **ARM Cortex-M3** *(non-UMAAL)* | Compact L1 asm, `UNIFIED_MONT_L1`, `POINT_VM`, `LOW_RAM_CT` | `ASM_MMOD=1`, `MULT_UNROLL`, `MODADDSUB`, `P256_MONT`, `ASM_384_OPT` (+ fused P-256 if `1c`) | `t4T1` (8pt), `SEL=2` | `SQ=1`, `t4T2` (16pt), `GCD=1+VT`, `EMBEDDED_INV_OPT`, `VM=3` (comb reuse) | **1c:** `t5T2` (32pt), `VM=3` (G4,Q4), `NFI=1`<br>**mc:** `VM=3` (G4,Q4), `NFI=1` | **1c:** `t5T4` (64pt), `wG=5`, `RCB_ENDGAME`<br>**mc:** `t5T2` (32pt), `wG=5` |
| **ARM Cortex-M0+** *(Thumb-1)* | Compact L1 looped asm, `UNIFIED_MONT_L1`, `POINT_VM` | `ASM_MMOD=1`, `P256_MONT`, `MODN=2`, `SQ=1` (looped), `EMBEDDED_INV_OPT` | `t4T1` (8pt), `SEL=2` | `MULT_UNROLL`, `EMBEDDED_SHA_ASM`, `VM=3` (comb reuse) (**1c:** + `t4T2`) | `t5T2` (32pt), `GCD=2+VT`, `VM=3` (G4,Q4), `NFI=1` | `MW=4`, `wG=5`, `RCB_ENDGAME` (**1c:** `t5T4` 64pt; `POINT_VM=0`) |
| **AVR** *(ATmega2560)* | Looped asm, `MODN=2`, `POINT_VM` (**mc:** `UNIFIED_MONT_L1`) | `ASM_MMOD=1`, `P256_MONT`, `SQ=1` (looped), `MODSQRT_ADDCHAIN` | `t4T1` (8pt) | `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `EMBEDDED_SHA_ASM` (**1c:** `t4T2`) | `VM=3` (G4,Q4), `NFI=1` (**1c:** `SQ=1`; **mc:** `t5T2`, `GCD=2+VT`) | `MODADDSUB`, `AVR_UNROLL_MISC`, `EMBEDDED_INV_OPT`, `MW=4`, `wG=5` (**1c:** `t5T4`, `GCD=2+VT`; **mc:** `SQ=1`) |
| **MSP430** *(MPY32/16)* | Looped asm, `MODN=2`, `POINT_VM` (`MPY32 1c`: `MCU_WEIER_FUSED`; **mc:** `UNIFIED_MONT_L1`) | `ASM_MMOD=1`, `ADDSUB_UNROLL`, `MODADDSUB`, `P256_MONT` | `t4T1` (8pt), `SEL=2`, `VM=3` (comb reuse), `EMBEDDED_SHA_ASM` | `t4T2` (16pt), `NFI=1` (**1c:** `MULT_UNROLL`) | **1c:** `SQ=1`, `t5T2`, `VM=3` (G4,Q4)<br>**mc:** `MULT_UNROLL` (+ `MCU_WEIER_FUSED` MPY32) | `GCD=2+VT`, `EMBEDDED_INV_OPT`, `wG=5` (`wG=4` `MPY16 mc`) (**1c:** `t5T4`; **mc:** `SQ=1`, `t5T2`, `VM=3`) |
| **MSP430** *(SW mult)* | Looped asm, `POINT_VM` (**mc:** `UNIFIED_MONT_L1`) | `ASM_MMOD=1`, `SQ=1` (looped) | `t4T1` (8pt), `SEL=2`, `VM=3` (comb reuse), `EMBEDDED_SHA_ASM` | **1c:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `MODN=2`, `t4T2`, `EMBEDDED_INV_OPT`<br>**mc:** `t4T2`, `NFI=1` | **1c:** `MODADDSUB`, `P256_MONT`, `SQ=1`, `t5T2`, `VM=3` (G4,Q4)<br>**mc:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `MODN=2`, `EMBEDDED_INV_OPT` | **1c:** `t5T4` (64pt), `MW=4`, `wG=5`, `NFI=1`<br>**mc:** `MODADDSUB`, `P256_MONT`, `SQ=1`, `t5T2`, `MW=4`, `VM=3` (**G4**,Q4) |
| **PIC18** *(XC8)* | Looped asm, `MODN=2`, `POINT_VM`, `EMBEDDED_SHA_ASM`, `MODSQRT_ADDCHAIN` | `ASM_MMOD=1`, `P256_MONT`, `SQ=1` (looped), `p18_isZero` | `t4T1` (8pt) | `t4T2` (16pt), `VM=3` (comb reuse) (**1c:** `ASM_MMOD=2`, `MULT_UNROLL`, `SQ=0`) | **1c:** `SQ=1`, `VM=3` (G4,Q4), `NFI=1`<br>**mc:** `ASM_MMOD=2`, `MULT_UNROLL`, `SQ=0` | `EMBEDDED_INV_OPT`, `wG=5` (**1c:** `t5T4`; **mc:** `SQ=1`, `t5T2`, `VM=3`, `NFI=1`) |
| **16-bit PIC** *(PIC24/dsPIC)* | Looped asm, `POINT_VM`, `MCU_SAFEGCD_ASM` | `ASM_MMOD=1`, `P256_MONT`, `SQ=1` (looped), `MODSQRT_ADDCHAIN` | `t4T1` (8pt) | `t4T2` (16pt) (**1c:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `MODN=2`; **mc:** `VM=3` comb reuse) | **1c:** `SQ=1`, `GCD=2+VT`, `VM=3` (G4,Q4)<br>**mc:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `MODN=2` | `SEL=2`, `wG=5`, `NFI=1` (**1c:** `t5T4`; **mc:** `SQ=1`, `t5T2`, `GCD=2+VT`, `VM=3`) |
| **dsPIC33A** *(XC-DSC)* | Looped asm, `ASM_MMOD=1`, `P256_MONT`, `MCU_WEIER_FUSED`, `MCU_SAFEGCD_ASM`, `POINT_VM` | `MULT_UNROLL`, `MODADDSUB` *(CT=1)*, `MODN=2`, `ASM_384_OPT`, `MODSQRT_ADDCHAIN` | `t4T1` (8pt), `SEL=2`, `SHA_OPT` | `t4T2` (16pt), `GCD=1+VT` | `VM=3` (G4,Q4) (**1c:** `SQ=1`, `MCU_WEIER_FUSED`) | `MW=4`, `wG=5`, `NFI=1` (**1c:** `t5T4`; **mc:** `SQ=1`, `t5T2`) |
| **MIPS32** *(PIC32, XC32)* | Looped asm, `ASM_MMOD=1`, `POINT_VM` (**1c:** `MCU_WEIER_FUSED`; **mc:** `UNIFIED_MONT_L1`) | `MULT_UNROLL`, `P256_MONT` (**1c:** `MODN=2`) | `t4T1` (8pt), `SEL=2`, `GCD=1`, `EMBEDDED_INV_OPT`, `SHA_OPT` | `MODADDSUB`, `t4T2` (16pt), `GCD_VT=1`, `ASM_384_OPT` (**1c:** `SQ=1`) | `t5T2` (32pt), `VM=3` (G4,Q4) (**mc:** `MODN=2`) | `MW=4`, `wG=5`, `ED25519_HALFSIZE` (**1c:** `t5T4`; **mc:** `SQ=1`, `MCU_WEIER_FUSED`, `NFI=1`) |
| **RISC-V** *(RV32IM(C))* | Looped asm, `ASM_MMOD=1`, `UNIFIED_MONT_L1`, `POINT_VM`, `LOW_RAM_CT` | `MULT_UNROLL`, `P256_MONT` (**1c:** `P256_FUSED`, `MODN=2`; + `ASM_384_OPT` if 384-bit) | `t4T1` (8pt), `SEL=2` (**mc:** `P256_FUSED_MC`) | `SQ=1`, `t4T2` (16pt), `GCD=1+VT`, `RV_SAFEGCD_ASM`, `VERIFY_COMB_REUSE`, `SHA_OPT` | `t5T2` (32pt), `VM=3` (G4,Q4), `NFI=1` (**mc:** `MODN=2`) | `MW=4`, `wG=5`, `RV_CT_MODADDSUB`, `ASM_384_OPT` (**1c:** `t5T4`) |
| **RISC-V** *(RV64IM(C))* | Looped asm, `ASM_MMOD=1`, `P256_MONT`, `UNIFIED_MONT_L1`, `POINT_VM`, `LOW_RAM_CT` | `MULT_UNROLL`, `RV_CT_MODADDSUB`, `ASM_384_OPT` (**1c:** `P256_FUSED`/`K256_FUSED`, `MODN=2`) | `t4T1` (8pt), `SEL=2` (**mc:** `P256_FUSED_MC`, `K256_FUSED`) | `SQ=1`, `t4T2` (16pt), `GCD=1+VT`, `RV_SAFEGCD_ASM`, `VERIFY_COMB_REUSE` | `t5T2` (32pt), `VM=3` (G4,Q4), `NFI=1` (**mc:** `MODN=2`) | `MW=4`, `wG=5` (**1c:** `t5T4`) |
| **ARM64** *(AArch64)* | `ARM64_ASM`, `ARM64_SAFEGCD62`, `P256_MONT`, `MODN=2`, `SAFEGCD_MONT_DIRECT`, `POINT_VM`, `LOW_RAM_CT` | `SQ=1`, `GCD=1` | `t4T2` (16pt), `ARM64_SHA_ASM`, `VM=3` (comb reuse) | `GCD_VT=1`, `wG=5`, `MODSQRT_ADDCHAIN`, `SHA_OPT`, `VERIFY_RECOVERABLE_HALFSIZE` | `t5T4` (64pt), `wG=8`, `NFI=1`, `COMPACT_TABLES`, `ED25519_HALFSIZE` | `ARM64_DESKTOP_TABLES` (0-doubling), `MW=4`, `SECP256K1_GLV` |
| **x86-64** *(GNU asm)* | `X64_ASM` (+ `BMI2+ADX`), `X64_SAFEGCD62`, `P256_MONT`, `MODN=2`, `SAFEGCD_MONT_DIRECT`, `POINT_VM`, `LOW_RAM_CT` | `SQ=1`, `GCD=1` | `t4T2` (16pt), `SEL=2`, `VM=3` (comb reuse) | `X64_P256_POINT_ASM`, `X64_SHA512_OPT`, `X64_RUNTIME_DISPATCH`, `GCD_VT=1`, `wG=5`, `ED25519_HALFSIZE` | `t5T4` (64pt), `wG=8`, `NFI=1`, `X64_FRONTIER_OPT`, `COMPACT_TABLES`, `VERIFY_RECOVERABLE_HALFSIZE` | `X64_DESKTOP_TABLES` (0-doubling), `X64_IFMA_WEIERSTRASS`, `MW=4`, `SECP256K1_GLV` & `GLV_ECDH` |
| **Generic C** | Fast reductions, `P256_MONT`, `MODN=2`, `POINT_VM` | `SQ=1`, `GCD=1` *(if `WORD_SIZE>=4`)* | `t4T1` (8pt) | `t4T2` (16pt), `GCD_VT=1`, `VM=3` (comb reuse) | `t4T2`, `VM=3` (G4,Q4), `NFI=1` | `MW=4`, `wG=5` (**1c:** `t5T4` 64pt) |

---

## 4. High-RAM Trade-Offs, `secp256k1` GLV & MSP430 48 KB Headroom

### 4A. `secp256k1` GLV Measured Impact (Single-Curve `L6`)

Measured delta on `secp256k1`-only **L6** (`uECC_MULT_WINDOW=4`, `uECC_VERIFY_METHOD=3`, `uECC_VERIFY_G_WINDOW=4`) adding both `uECC_SECP256K1_GLV=1` and `uECC_SECP256K1_GLV_ECDH=1` (enabled automatically at `L6` when `uECC_ONLY_SECP256K1`, plus on x86-64/ARM64):

| Target | L6 without GLV (Code / RAM) | L6 with GLV (Code / RAM) | ΔCode | ΔRAM | ECDH Speedup | Verify Speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ARM Cortex-M4 | 14,372 B / 1,324 B | 15,276 B / 1,460 B | `+904 B` (`+6.3%`) | `+136 B` | **+26.7%** | **+27.0%** |
| ARM Cortex-M3 | 15,092 B / 1,352 B | 16,004 B / 1,488 B | `+912 B` (`+6.0%`) | `+136 B` | **+27.8%** | **+27.3%** |
| ARM Cortex-M0+ | 14,540 B / 1,496 B | 15,440 B / 1,624 B | `+900 B` (`+6.2%`) | `+128 B` | **+28.6%** | **+27.6%** |
| AVR (ATmega2560) | 32,156 B / 1,494 B | 34,316 B / 1,521 B | `+2,160 B` (`+6.7%`) | `+27 B` | **+28.5%** | **+27.7%** |
| MSP430 (MPY32) | 19,986 B / 1,240 B | 21,168 B / 1,278 B | `+1,182 B` (`+5.9%`) | `+38 B` | **+28.4%** | **+27.9%** |
| MSP430 (SW mult) | 20,290 B / 1,330 B | 21,472 B / 1,367 B | `+1,182 B` (`+5.8%`) | `+37 B` | **+29.7%** | **+28.5%** |
| PIC18 (XC8) | 34,588 B / 2,167 B | 36,662 B / 2,232 B | `+2,074 B` (`+6.0%`) | `+65 B` | **+27.3%** | **+27.2%** |
| 16-bit PIC (PIC24/dsPIC) | 27,585 B / 1,674 B | 29,376 B / 1,704 B | `+1,791 B` (`+6.5%`) | `+30 B` | **+29.0%** | **+28.5%** |
| dsPIC33A (XC-DSC) | 25,232 B / 1,624 B | 27,236 B / 1,656 B | `+2,004 B` (`+7.9%`) | `+32 B` | **+29.2%** | **+28.7%** |
| MIPS32 (PIC32, XC32) | 33,896 B / 1,384 B | 36,024 B / 1,440 B | `+2,128 B` (`+6.3%`) | `+56 B` | **+29.8%** | **+29.1%** |
| RISC-V (RV32IMAC) | 19,844 B / 1,380 B | 21,112 B / 1,524 B | `+1,268 B` (`+6.4%`) | `+144 B` | **+30.0%** | **+29.2%** |
| RISC-V (RV64IMAC) | 18,356 B / 1,448 B | 19,618 B / 1,576 B | `+1,262 B` (`+6.9%`) | `+128 B` | **+29.3%** | **+28.6%** |
| ARM64 (AArch64) | 174,256 B / 2,448 B | 176,408 B / 2,464 B | `+2,152 B` (`+1.2%`) | `+16 B` | **+30.7%** | **+26.9%** |
| x86-64 (`gcc -O2`) | 186,722 B / 2,900 B | 189,062 B / 2,996 B | `+2,340 B` (`+1.3%`) | `+96 B` | **+32.2%** | **+27.1%** |

*Why GLV is opt-in in embedded multi-curve builds:* Both the generic and GLV code paths remain linked (`+1.4..+3.9 KB` for `GLV_ECDH` alone) with zero benefit to the other four curves.

### 4B. MSP430F5529 48 KB (`49,152 B`) Small-Model ROM Verification (`mc5` L6)

 * **MSP430 MPY32 `mc5` L6:** `40,628 B` (`CT=0`, `+8,524 B` headroom) / **`42,332 B`** (`CT=1`, `+6,820 B` headroom), peak RAM `930 B` (`CT=0`) / `930 B` (`CT=1`).
 * **MSP430 MPY16 `mc5` L6:** `44,976 B` (`CT=0`, `+4,176 B` headroom) / **`46,632 B`** (`CT=1`, `+2,520 B` headroom), peak RAM `928 B` (`CT=0`) / `930 B` (`CT=1`).
 * **MSP430 SW mult `mc5` L6:** `42,774 B` (`CT=0`, `+6,378 B` headroom) / **`46,450 B`** (`CT=1`, `+2,702 B` headroom), peak RAM `1,366 B` (`CT=0`) / `1,368 B` (`CT=1`). (`msp430_mpy16` and `msp430_sw` `mc5` `L6` stay at `uECC_VERIFY_G_WINDOW=4` so `CT=1` remains within 48 KB small-model ROM.)

### 4C. XIP-Cached MCUs (RP2040/RP2350, ESP32)

MCUs that execute from external QSPI Flash through a small XIP cache (e.g. RP2040/RP2350's 16 KB 2-way cache or ESP32's 16–32 KB cache) can experience set-associative cache thrashing at `L5`–`L6` when constant-time scans walk 4–6 KB precomputed comb tables alongside hot field-math code. For example, on a physical RP2350 (150 MHz), placing `L6` tables in SRAM cuts XIP misses by ~95% and speeds up KeyGen/Sign by **1.33x** on Hazard3 P-256, **1.83x** on Hazard3 Ed25519, and **1.22x** on Cortex-M33 Ed25519.

Because XIP cache presence, SRAM budget, and linker section names cannot be reliably detected from compiler ISA macros alone, two opt-in mechanisms are supported:

1. **Tables in SRAM via `uECC_COMB_PROGMEM`:** Override `uECC_COMB_PROGMEM` when compiling `uECC.c` on non-AVR targets to place all precomputed comb, verify, SHA, and VM tables into an SRAM section (trades ~4–10 KB static RAM at `L6` for near-zero table misses):
   - RP2040 / RP2350 (Pico SDK / Arduino-Pico): `-DuECC_COMB_PROGMEM='__attribute__((section(".time_critical.uecc")))'`
   - ESP32 (ESP-IDF / Arduino-ESP32): `-DuECC_COMB_PROGMEM='__attribute__((section(".dram0.data")))'`
2. **Full `uECC.o` (code + tables) in SRAM via linker script:** On platforms with custom linker placement (e.g. Pico SDK `copy_to_ram` / `*uECC.c.o(.text* .rodata*)` in `.time_critical`, ESP-IDF `linker.lf` `noflash`, or STM32 ITCM/DTCM), placing the entire `uECC.o` object in SRAM requires no C macros and eliminates both XIP Flash misses and XIP cache replacement timing jitter (useful alongside `uECC_CONSTANT_TIME=1` on cores with pseudo-random XIP replacement such as RP2350).

---

## 5. Per-Architecture Measured Benchmarks (`L0`–`L6`)

All measurements below were captured with `uECC_CONSTANT_TIME=0` (code = `.text` + `.rodata` or XC program memory; RAM = static `.data`/`.bss` + peak stack high-water mark across ECDH, KeyGen, Sign, and Verify). Speedup (`vs. L1`) is the geometric mean across all four operations.

### ARM Cortex-M4

*Thumb-2 with `UMAAL` (`arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Os`, QEMU `mps2-an386` icount).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 5,856 B | — | 876 B | 233.2M | 232.9M | 233.4M | 346.7M | 0.02x |
| **L1** | 5,547 B | — | 912 B | 4.75M | 4.72M | 4.78M | 8.28M | **1.00x** |
| **L2** *(default)* | 6,808 B | `+22.7%` | 776 B | 597K | 597K | 655K | 1.08M | **7.70x** |
| **L3** | 8,364 B | `+22.9%` | 792 B | 597K | 335K | 394K | 1.08M | **10.11x** |
| **L4** | 10,548 B | `+26.1%` | 848 B | 541K | 237K | 260K | 767K | **13.66x** |
| **L5** | 12,100 B | `+14.7%` | 1,000 B | 523K | 205K | 228K | 678K | **15.21x** |
| **L6** | 14,880 B | `+23.0%` | 1,384 B | 523K | 189K | 207K | 644K | **16.12x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 8,768 B | — | 956 B | 337.6M | 337.3M | 337.9M | 501.9M | 0.02x |
| **L1** | 8,064 B | — | 992 B | 5.31M | 5.28M | 5.41M | 9.39M | **1.00x** |
| **L2** *(default)* | 12,260 B | `+52.0%` | 816 B | 653K | 654K | 723K | 1.22M | **7.83x** |
| **L3** | 15,832 B | `+29.1%` | 888 B | 654K | 373K | 442K | 1.22M | **10.19x** |
| **L4** | 20,712 B | `+30.8%` | 928 B | 589K | 260K | 286K | 861K | **13.94x** |
| **L5** | 23,492 B | `+13.4%` | 1,072 B | 551K | 244K | 270K | 737K | **15.19x** |
| **L6** | 29,188 B | `+24.2%` | 1,456 B | 551K | 218K | 236K | 698K | **16.37x** |

 * Single-word-size builds enable unrolled `add`/`sub`/`rshift1` at **L1**; multi-size builds enable them at **L2**.
 * Single-curve `secp256r1` uses fused Montgomery `mult`/`square` from **L2**; multi-curve builds enable `uECC_ARM_P256_FUSED_MULTICURVE=1` and `uECC_MODN_MULT=2` at **L3**.
 * `secp160r1`-only builds keep `uECC_SQUARE_FUNC=0` (emits `#warning` if forced) and `uECC_MULT_WINDOW=0` at all levels.
 * `uECC_ARM_SECP256K1_FUSED=1` (`L2+` single-curve `secp256k1`, `L5+` multi-curve) fuses `UMAAL` multiplication/squaring with inline Crandall reduction.

### ARM Cortex-M3

*Thumb-2 without `UMAAL` (`arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -Os`, QEMU `mps2-an385` icount).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 5,860 B | — | 876 B | 233.2M | 232.9M | 233.4M | 346.7M | 0.02x |
| **L1** | 5,567 B | — | 912 B | 5.30M | 5.28M | 5.34M | 9.23M | **1.00x** |
| **L2** *(default)* | 7,472 B | `+34.2%` | 772 B | 1.10M | 1.10M | 1.16M | 1.83M | **4.81x** |
| **L3** | 9,036 B | `+20.9%` | 788 B | 1.10M | 550K | 609K | 1.83M | **6.72x** |
| **L4** | 11,520 B | `+27.5%` | 844 B | 991K | 385K | 408K | 1.28M | **9.11x** |
| **L5** | 13,072 B | `+13.5%` | 996 B | 972K | 326K | 349K | 1.15M | **10.19x** |
| **L6** | 15,504 B | `+18.6%` | 1,380 B | 972K | 298K | 321K | 1.10M | **10.78x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 8,768 B | — | 956 B | 337.6M | 337.3M | 337.9M | 501.9M | 0.02x |
| **L1** | 8,080 B | — | 992 B | 5.86M | 5.84M | 5.96M | 10.33M | **1.00x** |
| **L2** *(default)* | 13,788 B | `+70.6%` | 812 B | 1.16M | 1.16M | 1.23M | 1.97M | **5.05x** |
| **L3** | 17,364 B | `+25.9%` | 884 B | 1.16M | 588K | 657K | 1.97M | **6.99x** |
| **L4** | 22,924 B | `+32.0%` | 924 B | 1.04M | 408K | 435K | 1.38M | **9.54x** |
| **L5** | 24,720 B | `+7.8%` | 1,068 B | 1.01M | 397K | 423K | 1.23M | **10.02x** |
| **L6** | 30,432 B | `+23.1%` | 1,452 B | 1.01M | 343K | 369K | 1.17M | **10.89x** |

 * Without `UMAAL`, `uECC_MODN_MULT` stays `0` at all levels.

### ARM Cortex-M0+

*Thumb-1 (`arm-none-eabi-gcc -mcpu=cortex-m0plus -mthumb -Os`, QEMU `mps2-an385` icount).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 5,936 B | — | 880 B | 301.6M | 301.3M | 301.9M | 448.3M | 0.04x |
| **L1** | 5,548 B | — | 924 B | 12.44M | 12.38M | 12.48M | 21.57M | **1.00x** |
| **L2** *(default)* | 6,092 B | `+9.8%` | 772 B | 6.73M | 6.72M | 6.84M | 9.81M | **1.92x** |
| **L3** | 9,620 B | `+57.9%` | 976 B | 3.66M | 1.63M | 1.70M | 5.49M | **5.23x** |
| **L4** | 10,796 B | `+12.2%` | 1,032 B | 3.66M | 1.32M | 1.40M | 4.49M | **6.07x** |
| **L5** | 12,044 B | `+11.6%` | 1,160 B | 3.66M | 1.12M | 1.19M | 4.15M | **6.73x** |
| **L6** | 14,872 B | `+23.5%` | 1,504 B | 3.46M | 970K | 1.04M | 3.74M | **7.50x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 8,860 B | — | 960 B | 410.4M | 409.9M | 410.8M | 610.0M | 0.03x |
| **L1** | 8,224 B | — | 1,020 B | 13.10M | 13.04M | 13.21M | 22.97M | **1.00x** |
| **L2** *(default)* | 10,180 B | `+23.8%` | 820 B | 6.99M | 6.98M | 7.10M | 10.29M | **1.95x** |
| **L3** | 20,364 B | `+100.0%` | 1,060 B | 3.77M | 1.69M | 1.76M | 5.71M | **5.33x** |
| **L4** | 23,332 B | `+14.6%` | 1,124 B | 3.77M | 1.37M | 1.45M | 4.69M | **6.20x** |
| **L5** | 27,980 B | `+19.9%` | 1,252 B | 3.77M | 1.16M | 1.23M | 4.34M | **6.87x** |
| **L6** | 30,412 B | `+8.7%` | 1,560 B | 3.60M | 1.11M | 1.18M | 3.89M | **7.29x** |

 * Requires `-fomit-frame-pointer` (enabled at `-O1`+). `uECC_POINT_VM=1` stays active through **L5** on Weierstrass builds to keep Thumb-1 ROM compact.
 * Row-loop `uECC_SQUARE_FUNC=1` enters at **L2**; Karatsuba unrolled `mult` + `square` activate at **L4**.

### AVR (ATmega2560)

*`avr-gcc -mmcu=atmega2560 -Os`, cycle-accurate AVR simulator.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 11,664 B | — | 994 B | 2.24B | 2.24B | 2.24B | 3.33B | 0.03x |
| **L1** | 10,751 B | — | 855 B | 56.48M | 56.42M | 57.39M | 100.0M | **1.00x** |
| **L2** *(default)* | 12,541 B | `+16.6%` | 996 B | 41.98M | 41.93M | 42.86M | 62.48M | **1.40x** |
| **L3** | 15,446 B | `+23.2%` | 1,000 B | 41.70M | 18.10M | 19.03M | 61.89M | **2.13x** |
| **L4** | 18,950 B | `+22.7%` | 1,075 B | 18.61M | 8.85M | 9.56M | 30.01M | **4.44x** |
| **L5** | 23,764 B | `+25.4%` | 1,172 B | 17.23M | 6.53M | 7.27M | 20.95M | **5.72x** |
| **L6** | 31,378 B | `+32.0%` | 1,180 B | 16.80M | 4.73M | 5.09M | 18.63M | **7.02x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 16,304 B | — | 1,673 B | 2.74B | 2.74B | 2.74B | 4.07B | 0.03x |
| **L1** | 15,142 B | — | 1,599 B | 72.23M | 71.88M | 72.68M | 125.8M | **1.00x** |
| **L2** *(default)* | 21,941 B | `+44.9%` | 1,600 B | 42.08M | 42.03M | 42.96M | 62.57M | **1.78x** |
| **L3** | 27,335 B | `+24.6%` | 1,620 B | 41.78M | 18.14M | 19.08M | 61.94M | **2.70x** |
| **L4** | 39,251 B | `+43.6%` | 1,695 B | 18.75M | 8.92M | 9.64M | 30.16M | **5.59x** |
| **L5** | 50,797 B | `+29.4%` | 1,809 B | 18.38M | 5.81M | 6.18M | 22.40M | **7.53x** |
| **L6** | 64,167 B | `+26.3%` | 1,818 B | 16.91M | 5.26M | 5.63M | 18.77M | **8.43x** |

 * Requires `-O1` or higher. `uECC_SAFEGCD=1` is unsupported (`#error`); `uECC_P256_MONTGOMERY=1` without `uECC_ASM_MMOD` emits `#warning`.
 * `uECC_SQUARE_FUNC` is `1` at **L2–L3** (looped square), `0` at **L4** (when Karatsuba `mult` + unrolled `add`/`sub` enter), and `1` again at **L5** (`1c`) / **L6** (`mc`).

### MSP430 (MPY32)

*`msp430-elf-gcc -mmcu=msp430f5529 -Os` (`uECC_MSP430_HWMULT=32`, small model).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 7,838 B | — | 806 B | 1.83B | 1.83B | 1.83B | 2.72B | 0.01x |
| **L1** | 7,232 B | — | 634 B | 20.46M | 20.43M | 20.83M | 36.22M | **1.00x** |
| **L2** *(default)* | 8,662 B | `+19.8%` | 704 B | 7.93M | 7.92M | 8.18M | 12.58M | **2.64x** |
| **L3** | 11,440 B | `+32.1%` | 718 B | 7.70M | 3.63M | 3.88M | 9.96M | **4.13x** |
| **L4** | 13,980 B | `+22.2%` | 892 B | 6.71M | 2.62M | 2.87M | 8.44M | **5.22x** |
| **L5** | 16,888 B | `+20.8%` | 922 B | 6.45M | 2.16M | 2.43M | 7.69M | **5.90x** |
| **L6** | 20,490 B | `+21.3%` | 922 B | 6.40M | 1.92M | 2.13M | 7.38M | **6.36x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 11,346 B | — | 832 B | 1.93B | 1.93B | 1.93B | 2.87B | 0.01x |
| **L1** | 10,752 B | — | 848 B | 17.54M | 17.46M | 17.84M | 30.94M | **1.00x** |
| **L2** *(default)* | 14,316 B | `+33.1%` | 728 B | 8.11M | 8.10M | 8.38M | 12.98M | **2.21x** |
| **L3** | 18,582 B | `+29.8%` | 780 B | 8.11M | 3.86M | 4.14M | 10.62M | **3.33x** |
| **L4** | 23,078 B | `+24.2%` | 932 B | 7.85M | 3.04M | 3.32M | 9.54M | **3.87x** |
| **L5** | 32,346 B | `+40.2%` | 900 B | 6.85M | 2.32M | 2.61M | 8.40M | **4.69x** |
| **L6** | 40,628 B | `+25.6%` | 930 B | 6.52M | 2.17M | 2.38M | 7.61M | **5.07x** |

 * Devices with 16-bit `MPY16` (`uECC_MSP430_HWMULT=16`) share the same `L0`–`L6` ladder (with `uECC_VERIFY_G_WINDOW=4` on `mc5` `L6` to stay within 48 KB small-model ROM).

### MSP430 (SW mult)

*`msp430-elf-gcc -mmcu=msp430f5529 -mhwmult=none -DuECC_MSP430_HWMULT=0 -Os`.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 7,854 B | — | 806 B | 2.14B | 2.14B | 2.14B | 3.18B | 0.04x |
| **L1** | 7,582 B | — | 630 B | 84.09M | 84.00M | 84.72M | 146.8M | **1.00x** |
| **L2** *(default)* | 8,834 B | `+16.5%` | 668 B | 63.91M | 63.83M | 64.55M | 88.90M | **1.39x** |
| **L3** | 11,172 B | `+26.5%` | 728 B | 63.92M | 25.95M | 26.65M | 71.94M | **2.29x** |
| **L4** | 14,182 B | `+26.9%` | 1,014 B | 39.64M | 13.80M | 14.27M | 47.45M | **3.92x** |
| **L5** | 17,606 B | `+24.1%` | 1,012 B | 37.25M | 10.46M | 10.93M | 40.72M | **4.74x** |
| **L6** | 19,796 B | `+12.4%` | 1,332 B | 35.64M | 9.41M | 9.87M | 39.55M | **5.09x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 11,370 B | — | 832 B | 2.25B | 2.25B | 2.25B | 3.34B | 0.07x |
| **L1** | 10,614 B | — | 834 B | 148.8M | 148.0M | 148.7M | 255.9M | **1.00x** |
| **L2** *(default)* | 14,720 B | `+38.7%` | 686 B | 64.00M | 63.92M | 64.66M | 89.13M | **2.44x** |
| **L3** | 18,970 B | `+28.9%` | 778 B | 64.00M | 26.02M | 26.74M | 72.14M | **4.02x** |
| **L4** | 22,594 B | `+19.1%` | 927 B | 63.73M | 21.19M | 21.90M | 68.76M | **4.51x** |
| **L5** | 31,172 B | `+38.0%` | 1,054 B | 39.82M | 13.90M | 14.39M | 47.80M | **6.85x** |
| **L6** | 42,774 B | `+37.2%` | 1,366 B | 36.00M | 10.55M | 11.03M | 41.03M | **8.36x** |

 * `uECC_P256_MONTGOMERY` is deferred until **L5** (`1c`) / **L6** (`mc`) because software multiplication dominates over Solinas vs. Montgomery reduction.
 * Multi-curve **L6** uses `uECC_VERIFY_G_WINDOW=4` so `uECC_CONSTANT_TIME=1` stays within MSP430F5529's 48 KB small-model ROM (`46,450 B`).

### PIC18 (XC8)

*Microchip XC8 v3.10 (`-mcpu=PIC18F57Q84 -O2`), program bytes & compiled-stack RAM.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 15,794 B | — | 1,396 B | 7.70B | 7.69B | 7.70B | 11.44B | 0.01x |
| **L1** | 14,764 B | — | 1,260 B | 69.59M | 69.51M | 70.18M | 122.3M | **1.00x** |
| **L2** *(default)* | 17,354 B | `+17.5%` | 1,347 B | 33.41M | 33.35M | 34.00M | 56.46M | **2.10x** |
| **L3** | 20,456 B | `+17.9%` | 1,504 B | 33.41M | 14.35M | 15.01M | 56.46M | **3.18x** |
| **L4** | 24,424 B | `+19.4%` | 1,577 B | 33.41M | 11.71M | 12.37M | 38.89M | **3.85x** |
| **L5** | 27,994 B | `+14.6%` | 1,805 B | 19.39M | 7.26M | 7.82M | 24.34M | **6.27x** |
| **L6** | 34,528 B | `+23.3%` | 1,797 B | 17.80M | 5.09M | 5.65M | 19.58M | **8.02x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 19,288 B | — | 1,409 B | 7.70B | 7.69B | 7.70B | 11.44B | 0.01x |
| **L1** | 20,596 B | — | 1,321 B | 69.69M | 69.61M | 70.29M | 122.5M | **1.00x** |
| **L2** *(default)* | 25,032 B | `+21.5%` | 1,360 B | 33.51M | 33.45M | 34.10M | 56.64M | **2.10x** |
| **L3** | 30,078 B | `+20.2%` | 1,523 B | 33.51M | 14.40M | 15.06M | 56.64M | **3.17x** |
| **L4** | 35,644 B | `+18.5%` | 1,589 B | 33.51M | 11.74M | 12.40M | 39.01M | **3.85x** |
| **L5** | 51,518 B | `+44.5%` | 1,809 B | 19.53M | 7.31M | 7.87M | 24.52M | **6.24x** |
| **L6** | 67,696 B | `+31.4%` | 1,809 B | 17.94M | 5.61M | 6.17M | 19.75M | **7.64x** |

 * XC8 overlays non-overlapping compiled-stack frames statically. Multi-curve builds defer Karatsuba `kmult` (`uECC_ASM_MULT_UNROLL=1` and `uECC_ASM_MMOD=2`) from **L4** to **L5**.

### 16-bit PIC (PIC24/dsPIC)

*Microchip XC16 v2.10 (`-mcpu=24FJ1024GB610 -O2`), 24-bit instruction-byte units.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 11,436 B | — | 1,192 B | 446.0M | 445.5M | 446.5M | 663.1M | 0.03x |
| **L1** | 10,497 B | — | 998 B | 12.71M | 12.70M | 12.88M | 22.52M | **1.00x** |
| **L2** *(default)* | 12,051 B | `+14.8%` | 1,084 B | 7.04M | 7.03M | 7.20M | 10.84M | **1.87x** |
| **L3** | 14,103 B | `+17.0%` | 1,084 B | 7.04M | 3.23M | 3.41M | 10.84M | **2.73x** |
| **L4** | 15,972 B | `+13.3%` | 1,174 B | 3.73M | 1.83M | 1.97M | 5.99M | **4.91x** |
| **L5** | 22,407 B | `+40.3%` | 1,360 B | 3.53M | 1.38M | 1.46M | 4.41M | **6.21x** |
| **L6** | 28,470 B | `+27.1%` | 1,360 B | 3.53M | 1.07M | 1.15M | 4.06M | **7.16x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 17,184 B | — | 1,218 B | 590.9M | 590.3M | 591.5M | 878.3M | 0.02x |
| **L1** | 16,809 B | — | 1,028 B | 12.92M | 12.90M | 13.09M | 22.90M | **1.00x** |
| **L2** *(default)* | 21,798 B | `+29.7%` | 1,104 B | 7.07M | 7.06M | 7.24M | 10.91M | **1.89x** |
| **L3** | 26,970 B | `+23.7%` | 1,104 B | 7.07M | 3.26M | 3.44M | 10.91M | **2.76x** |
| **L4** | 31,746 B | `+17.7%` | 1,142 B | 7.07M | 2.64M | 2.83M | 9.09M | **3.19x** |
| **L5** | 43,389 B | `+36.7%` | 1,400 B | 3.71M | 1.46M | 1.54M | 4.76M | **5.95x** |
| **L6** | 60,939 B | `+40.4%` | 1,402 B | 3.57M | 1.19M | 1.27M | 4.12M | **6.88x** |

 * Program memory is in XC16's 24-bit instruction-byte units (multiply by `2/3` for 16-bit instruction-word count). Multi-curve builds defer unrolled `mult`/`add`/`sub`/`modAdd`/`modSub` from **L4** to **L5**.

### dsPIC33A (XC-DSC)

*Microchip XC-DSC v4.00 (`-mcpu=33AK128MC106 -O2`), 32-bit DSC core.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 15,464 B | — | 1,276 B | 239.4M | 239.1M | 239.6M | 355.9M | 0.01x |
| **L1** | 13,100 B | — | 1,072 B | 2.01M | 2.01M | 2.09M | 3.70M | **1.00x** |
| **L2** *(default)* | 15,180 B | `+15.9%` | 1,324 B | 1.53M | 1.53M | 1.61M | 2.58M | **1.34x** |
| **L3** | 17,620 B | `+16.1%` | 1,324 B | 1.53M | 768K | 850K | 2.58M | **1.87x** |
| **L4** | 20,512 B | `+16.4%` | 1,324 B | 1.37M | 656K | 686K | 2.21M | **2.19x** |
| **L5** | 22,908 B | `+11.7%` | 1,320 B | 1.36M | 525K | 554K | 1.75M | **2.59x** |
| **L6** | 26,572 B | `+16.0%` | 1,316 B | 1.36M | 410K | 439K | 1.62M | **2.98x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 22,800 B | — | — | *sim error (XC-DSC L0)* | — | — | — | — |
| **L1** | 23,028 B | — | 1,152 B | 2.04M | 2.04M | 2.14M | 3.78M | **1.00x** |
| **L2** *(default)* | 28,792 B | `+25.0%` | 1,376 B | 1.58M | 1.58M | 1.67M | 2.67M | **1.32x** |
| **L3** | 33,468 B | `+16.2%` | 1,376 B | 1.58M | 801K | 892K | 2.67M | **1.83x** |
| **L4** | 37,840 B | `+13.1%` | 1,376 B | 1.40M | 679K | 709K | 2.27M | **2.17x** |
| **L5** | 43,824 B | `+15.8%` | 1,604 B | 1.39M | 544K | 574K | 1.82M | **2.56x** |
| **L6** | 50,680 B | `+15.6%` | 1,604 B | 1.39M | 468K | 499K | 1.69M | **2.81x** |

 * `uECC_ASM_MMOD=1`, `uECC_P256_MONTGOMERY=1`, and `uECC_MCU_WEIER_FUSED=1` are active from **L1**. Unrolled CT `modAdd`/`modSub` activates automatically at `L >= 2` when `uECC_CONSTANT_TIME=1`.

### MIPS32 (PIC32, XC32)

*Microchip XC32 v5.10 (`-mprocessor=32MX795F512L -O2`), QEMU `4KEc` instructions.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 19,940 B | — | 1,020 B | *sim timeout* | — | — | — | — |
| **L1** | 15,660 B | — | 816 B | 3.60M | 3.60M | 3.75M | 6.56M | **1.00x** |
| **L2** *(default)* | 19,336 B | `+23.5%` | 816 B | 1.98M | 1.98M | 2.13M | 3.44M | **1.83x** |
| **L3** | 23,832 B | `+23.3%` | 868 B | 1.75M | 845K | 872K | 2.86M | **3.05x** |
| **L4** | 26,616 B | `+11.7%` | 872 B | 1.63M | 631K | 658K | 2.13M | **3.85x** |
| **L5** | 30,436 B | `+14.4%` | 1,072 B | 1.58M | 522K | 551K | 1.96M | **4.35x** |
| **L6** | 32,732 B | `+7.5%` | 1,072 B | 1.58M | 471K | 499K | 1.91M | **4.60x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 22,152 B | — | 1,052 B | *sim timeout* | — | — | — | — |
| **L1** | 18,284 B | — | 1,028 B | 6.77M | 6.74M | 6.89M | 12.00M | **1.00x** |
| **L2** *(default)* | 26,444 B | `+44.6%` | 864 B | 2.12M | 2.13M | 2.28M | 3.67M | **3.16x** |
| **L3** | 33,592 B | `+27.0%` | 992 B | 1.89M | 913K | 946K | 3.13M | **5.21x** |
| **L4** | 38,596 B | `+14.9%` | 1,256 B | 1.85M | 715K | 741K | 2.47M | **6.28x** |
| **L5** | 47,060 B | `+21.9%` | 1,256 B | 1.74M | 573K | 601K | 2.21M | **7.30x** |
| **L6** | 65,800 B | `+39.8%` | 1,112 B | 1.59M | 530K | 558K | 1.94M | **8.01x** |

 * Constant-time `uECC_ASM_MMOD=1` is active from **L1**; scheduled constant-time assembly `uECC_SAFEGCD=1` enters at **L3** (`+VT` at **L4**). microMIPS (PIC32MM) code is ~25–30% smaller.

### RISC-V (RV32IMAC)

*`riscv64-unknown-elf-gcc -march=rv32imac -mabi=ilp32 -Os`, QEMU `qemu-riscv32` instructions.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 8,502 B | — | 908 B | *sim timeout* | — | — | — | — |
| **L1** | 8,077 B | — | 916 B | 6.86M | 6.82M | 6.97M | 12.11M | **1.00x** |
| **L2** *(default)* | 10,808 B | `+33.8%` | 752 B | 2.63M | 2.63M | 2.78M | 4.40M | **2.61x** |
| **L3** | 12,598 B | `+16.6%` | 768 B | 2.63M | 1.31M | 1.45M | 4.26M | **3.69x** |
| **L4** | 16,000 B | `+27.0%` | 912 B | 2.48M | 944K | 981K | 3.29M | **4.78x** |
| **L5** | 17,214 B | `+7.6%` | 1,040 B | 2.48M | 805K | 845K | 3.05M | **5.26x** |
| **L6** | 21,160 B | `+22.9%` | 1,412 B | 2.44M | 706K | 746K | 2.82M | **5.75x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 11,862 B | — | 956 B | *sim timeout* | — | — | — | — |
| **L1** | 11,182 B | — | 964 B | 7.02M | 6.99M | 7.14M | 12.43M | **1.00x** |
| **L2** *(default)* | 16,348 B | `+46.2%` | 848 B | 2.81M | 2.81M | 2.97M | 4.72M | **2.50x** |
| **L3** | 21,108 B | `+29.1%` | 816 B | 2.67M | 1.34M | 1.50M | 4.37M | **3.69x** |
| **L4** | 26,992 B | `+27.9%` | 944 B | 2.51M | 961K | 1.00M | 3.36M | **4.81x** |
| **L5** | 31,476 B | `+16.6%` | 1,072 B | 2.51M | 819K | 861K | 3.11M | **5.30x** |
| **L6** | 40,776 B | `+29.5%` | 1,444 B | 2.46M | 797K | 837K | 2.87M | **5.51x** |

 * Full assembly kernels require the M extension (`__riscv_mul`) and 32 registers (RV32EM falls back to portable C with hardware multiply; M-less RV32I/RV32E cores fall back to portable C with constant-time software-multiply inline assembly `asm_riscv_nomul.inc` at `L >= 1` on GCC/Clang); does not require `-fomit-frame-pointer`. Automatically leverages `Zba`/`Zbb` and `RVV` when enabled by `-march`.

### RISC-V (RV64IMAC)

*`riscv64-unknown-elf-gcc -march=rv64imac -mabi=lp64 -Os`, QEMU `qemu-riscv64` instructions.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 8,646 B | — | 1,032 B | *sim timeout* | — | — | — | — |
| **L1** | 8,119 B | — | 928 B | 2.28M | 2.27M | 2.36M | 4.14M | **1.00x** |
| **L2** *(default)* | 10,916 B | `+34.5%` | 880 B | 961K | 962K | 1.05M | 1.69M | **2.36x** |
| **L3** | 12,744 B | `+16.7%` | 920 B | 960K | 511K | 597K | 1.60M | **3.23x** |
| **L4** | 16,206 B | `+27.2%` | 1,016 B | 876K | 351K | 370K | 1.21M | **4.39x** |
| **L5** | 17,424 B | `+7.5%` | 1,144 B | 876K | 305K | 324K | 1.12M | **4.79x** |
| **L6** | 19,808 B | `+13.7%` | 1,480 B | 876K | 276K | 295K | 1.06M | **5.09x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 12,180 B | — | 1,128 B | *sim timeout* | — | — | — | — |
| **L1** | 11,552 B | — | 1,032 B | 3.15M | 3.13M | 3.23M | 5.64M | **1.00x** |
| **L2** *(default)* | 16,316 B | `+41.2%` | 968 B | 1.09M | 1.09M | 1.19M | 1.93M | **2.85x** |
| **L3** | 22,148 B | `+35.7%` | 1,048 B | 1.02M | 552K | 648K | 1.73M | **4.11x** |
| **L4** | 29,120 B | `+31.5%` | 1,168 B | 900K | 368K | 389K | 1.25M | **5.77x** |
| **L5** | 33,706 B | `+15.7%` | 1,256 B | 900K | 319K | 338K | 1.17M | **6.31x** |
| **L6** | 35,648 B | `+5.8%` | 1,608 B | 900K | 319K | 338K | 1.11M | **6.39x** |

 * Uses 64-bit limbs (`uECC_WORD_SIZE=8`) with `mul`/`mulhu` (`__riscv_mul`; M-less RV64I falls back to portable C with constant-time software-multiply inline assembly `asm_riscv_nomul.inc` at `L >= 1` on GCC/Clang) and does not require `-fomit-frame-pointer`.

### ARM64 (AArch64, `uECC_ARM64_ASM=1`)

*`clang --target=aarch64-linux-gnu -O2` (`uECC_WORD_SIZE=8`), QEMU `qemu-aarch64` `qcount` instructions.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 19,852 B | — | 1,032 B | 53.25M | 53.19M | 53.29M | 79.12M | 0.01x |
| **L1** | 16,381 B | — | 968 B | 507K | 507K | 530K | 963K | **1.00x** |
| **L2** *(default)* | 22,920 B | `+39.9%` | 1,128 B | 420K | 420K | 443K | 658K | **1.26x** |
| **L3** | 25,816 B | `+12.6%` | 1,328 B | 407K | 194K | 204K | 516K | **1.99x** |
| **L4** | 27,600 B | `+6.9%` | 1,400 B | 407K | 159K | 170K | 482K | **2.23x** |
| **L5** | 34,296 B | `+24.3%` | 1,720 B | 407K | 126K | 136K | 444K | **2.55x** |
| **L6** | 178,004 B | `+419.0%` | 1,712 B | 407K | 92.2K | 103K | 444K | **2.96x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 41,056 B | — | 1,176 B | 123.3M | 123.1M | 123.4M | 183.2M | 0.01x |
| **L1** | 26,292 B | — | 1,112 B | 823K | 820K | 868K | 1.54M | **1.00x** |
| **L2** *(default)* | 37,604 B | `+43.0%` | 2,096 B | 513K | 513K | 562K | 855K | **1.63x** |
| **L3** | 46,392 B | `+23.4%` | 2,328 B | 474K | 234K | 246K | 634K | **2.69x** |
| **L4** | 54,772 B | `+18.1%` | 2,384 B | 474K | 190K | 202K | 590K | **3.03x** |
| **L5** | 83,328 B | `+52.1%` | 2,672 B | 474K | 149K | 161K | 545K | **3.47x** |
| **L6** | 650,884 B | `+681.1%` | 3,096 B | 474K | 105K | 117K | 545K | **4.11x** |

 * `uECC_ARM64_ASM=1` and `uECC_ARM64_SAFEGCD62=1` are active from **L1**; `uECC_ARM64_SHA_ASM=1` enters at **L3** (and automatically uses ARMv8 SHA2 hardware instructions when compiled with `+crypto`/`+sha2`/`+sha3`); `uECC_ARM64_DESKTOP_TABLES=1` (0-doubling precomputed tables) enters at **L6**.

### x86-64 (`uECC_X64_ASM=1`)

*`gcc -O2` portable binary on x86-64 Linux (`uECC_WORD_SIZE=8`, Intel Xeon Ice Lake @ 2.60 GHz, idle-CPU min wall time in us; `uECC_X64_RUNTIME_DISPATCH=1` activates `BMI2+ADX`, `AVX2`, `AVX-512 IFMA`, and `SHA-NI` automatically from **L4** upward).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (us) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 18,771 B | — | 1,112 B | 11449.7 us | 11464.4 us | 11479.4 us | 16462.6 us | 0.01x |
| **L1** | 17,954 B | — | 896 B | 72.8 us | 72.3 us | 80.7 us | 128.9 us | **1.00x** |
| **L2** *(default)* | 23,292 B | `+29.7%` | 1,120 B | 63.8 us | 63.6 us | 72.1 us | 96.8 us | **1.18x** |
| **L3** | 32,031 B | `+37.5%` | 1,736 B | 57.9 us | 20.8 us | 22.7 us | 68.5 us | **2.33x** |
| **L4** | 38,602 B | `+20.5%` | 2,204 B | 43.7 us | 16.1 us | 17.8 us | 47.6 us | **3.10x** |
| **L5** | 45,370 B | `+17.5%` | 2,236 B | 43.8 us | 12.5 us | 14.2 us | 45.0 us | **3.54x** |
| **L6** | 214,861 B | `+373.6%` | 10,204 B | 43.5 us | 8.7 us | 11.0 us | 45.3 us | **4.14x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (us) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 26,338 B | — | 1,280 B | 11867.3 us | 11854.7 us | 11880.0 us | 17027.3 us | 0.01x |
| **L1** | 23,397 B | — | 1,176 B | 117.5 us | 116.5 us | 126.5 us | 199.4 us | **1.00x** |
| **L2** *(default)* | 33,281 B | `+42.2%` | 2,120 B | 64.9 us | 64.6 us | 74.1 us | 107.3 us | **1.79x** |
| **L3** | 49,639 B | `+49.2%` | 2,552 B | 57.8 us | 21.5 us | 23.5 us | 71.3 us | **3.59x** |
| **L4** | 76,325 B | `+53.8%` | 3,140 B | 44.0 us | 16.3 us | 18.2 us | 47.7 us | **4.85x** |
| **L5** | 105,093 B | `+37.7%` | 3,124 B | 44.0 us | 12.6 us | 14.6 us | 45.3 us | **5.54x** |
| **L6** | 701,601 B | `+567.6%` | 11,076 B | 43.5 us | 8.9 us | 11.4 us | 45.5 us | **6.44x** |

 * **Static x86-64 ISA variants at L6 (`secp256r1` / `secp384r1`):**
   * Pure baseline (`-DuECC_X64_RUNTIME_DISPATCH=0`, no ADX/IFMA): `secp256r1` `50.2 us / 11.6 us / 13.5 us / 51.8 us` (`181,141 B`, `2,904 B` RAM); `secp384r1` `174.1 us / 33.5 us / 36.7 us / 184.9 us`.
   * Static `BMI2+ADX` (`-mbmi2 -madx -DuECC_X64_RUNTIME_DISPATCH=0`): `secp256r1` `43.9 us / 10.4 us / 12.2 us / 45.0 us`; `secp384r1` `155.8 us / 30.6 us / 33.6 us / 164.7 us`; `secp256k1` (GLV) `32.6 us / 11.0 us / 12.8 us / 37.9 us`.
   * Static Ice Lake AVX-512 IFMA (`-march=icelake-client`): `secp256r1` `43.6 us / 8.7 us / 11.1 us / 45.2 us` (`211,667 B`); `secp384r1` `122.6 us / 18.6 us / 22.5 us / 133.9 us` (`443,811 B`).
 * Generic C platforms (`uECC_x86`, RV32EM and M-less `uECC_riscv32`, M-less `uECC_riscv64`, `uECC_arch_other`) share the generic C level ladder without `uECC_X64_ASM`/`uECC_ARM64_ASM` (`uECC_SAFEGCD=1` requires `uECC_WORD_SIZE >= 4`; M-less RISC-V uses `asm_riscv_nomul.inc` on GCC/Clang at `L >= 1` and rejects `uECC_CONSTANT_TIME=1` only without GNU/Clang inline assembly).

---

## 6. Opt-In X25519 Benchmarks (`L0`–`L6`)

Measured with `uECC_SUPPORTS_x25519=1` and all Weierstrass curves disabled (`uECC_CONSTANT_TIME=0`, RFC 7748 §6.1 vectors):

* **L0–L2:** Zero lookup tables. `L2` enables core assembly, `uECC_X25519_PTR_SWAP=1` when `uECC_CACHE_SAFE=0`, `uECC_X25519_FUSED_MUL=1` on standalone ARM32/Thumb-2 and RISC-V, and `uECC_X25519_ASM_HELPERS=1` where high-ROI (`L1` PIC18; `L2` PIC24/dsPIC33A/MIPS/RISC-V/MSP430-MPY32).
* **L3:** Adds the 8-point Ed25519 signed Niels fixed-base comb (`uECC_X25519_COMB=1`, `768 B` table) for `~2x` faster key generation (+ `ASM_HELPERS` on ARM/AVR/MSP430-MPY16, `PTR_SWAP` on PIC18).
* **L4:** Expands to 16-point comb (`COMB=2`, `1.5 KB`), unrolled multiplication, `SAFEGCD=1` on 32/64-bit targets, and `FUSED_MUL` on Thumb-1, AVR, and standalone MSP430-MPY32.
* **L5:** Expands to 32-point `t4T4` comb (`COMB=3`, `3.0 KB`, 8-way scan; `COMB=6` on desktop), `CLAMP_TAIL=1`, `ASM_ADDSUB=1` (ARM32/Thumb-2, AVR, PIC), and `ASM_HELPERS` on MSP430-SW.
* **L6:** Expands to 64-point comb (`COMB=6` `t5T4`, `6.0 KB`, standalone only; desktop 0-doubling tables + AVX-512 IFMA on x86-64), `SAFEGCD=2` on 8/16-bit and Thumb-1 targets, and `ASM_ADDSUB` on MSP430/MIPS32/RISC-V.

X25519 always uses constant-time Fermat (`L0`–`L3` / `L0`–`L5`) or constant-time SafeGCD (`L4`–`L6` / `L6`) inversion — `uECC_SAFEGCD_VT` is never used on unblinded X25519 `Z` — and achieves verified **0-cycle / 0-instruction spread** across all 20 verified targets (`L1`–`L6`) with `uECC_CONSTANT_TIME=1`.

| Architecture | Unit | L0 | L1 | L2 *(default)* | L3 | L4 | L5 | L6 *(max)* | Peak RAM (L2 -> L6) |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **ARM Cortex-M4** | icount | 1,776 B<br>3.90M / 3.60M | 1,722 B<br>3.13M / 2.90M | 2,148 B<br>402K / 378K | 4,324 B<br>401K / 219K | 6,692 B<br>359K / 164K | 8,324 B<br>356K / 148K | 11,628 B<br>356K / 145K | 520 -> 800 B |
| **ARM Cortex-M3** | icount | 1,792 B<br>3.90M / 3.60M | 1,738 B<br>3.13M / 2.90M | 2,676 B<br>858K / 794K | 4,820 B<br>857K / 417K | 7,536 B<br>694K / 269K | 9,352 B<br>681K / 237K | 12,656 B<br>681K / 217K | 532 -> 800 B |
| **ARM Cortex-M0+** | icount | 1,832 B<br>14.5M / 13.2M | 1,750 B<br>6.60M / 6.05M | 2,284 B<br>4.68M / 4.20M | 5,472 B<br>2.86M / 1.37M | 7,352 B<br>2.69M / 962K | 9,008 B<br>2.66M / 841K | 12,192 B<br>2.66M / 733K | 544 -> 992 B |
| **AVR (ATmega2560)** | cycles | 3,084 B<br>102.1M / 92.8M | 2,694 B<br>38.9M / 35.7M | 3,010 B<br>32.0M / 28.8M | 5,788 B<br>30.1M / 14.2M | 10,480 B<br>15.1M / 5.82M | 15,188 B<br>12.7M / 4.60M | 21,798 B<br>12.0M / 3.46M | 478 -> 831 B |
| **MSP430 (MPY32)** | cycles | 2,514 B<br>44.0M / 40.1M | 2,114 B<br>7.92M / 7.50M | 2,990 B<br>6.41M / 5.88M | 4,680 B<br>6.41M / 3.10M | 7,296 B<br>5.30M / 2.14M | 10,722 B<br>4.73M / 1.78M | 15,742 B<br>4.53M / 1.49M | 482 -> 722 B |
| **MSP430 (MPY16)** | cycles | 2,514 B<br>42.6M / 38.8M | 2,054 B<br>14.2M / 13.1M | 2,952 B<br>13.2M / 12.0M | 5,516 B<br>13.2M / 4.99M | 8,772 B<br>9.27M / 3.57M | 11,386 B<br>8.03M / 3.22M | 17,950 B<br>7.55M / 2.15M | 480 -> 722 B |
| **MSP430 (SW mult)** | cycles | 2,584 B<br>330.2M / 296.1M | 2,406 B<br>69.0M / 62.5M | 3,370 B<br>54.0M / 47.4M | 4,974 B<br>53.8M / 25.0M | 7,298 B<br>39.0M / 14.2M | 11,046 B<br>34.8M / 11.6M | 16,928 B<br>32.4M / 7.76M | 514 -> 732 B |
| **PIC18 (XC8)** | cycles | 5,902 B<br>346.9M / 314.4M | 4,970 B<br>32.8M / 29.8M | 5,616 B<br>28.1M / 25.0M | 8,682 B<br>28.0M / 13.2M | 12,944 B<br>17.3M / 6.60M | 18,544 B<br>14.5M / 5.13M | 26,276 B<br>13.9M / 3.97M | 702 -> 1,154 B |
| **16-bit PIC (PIC24/dsPIC)** | cycles | 4,083 B<br>16.8M / 15.4M | 3,624 B<br>6.51M / 6.06M | 4,398 B<br>5.69M / 5.15M | 7,056 B<br>5.69M / 2.69M | 9,054 B<br>3.42M / 1.37M | 13,989 B<br>3.17M / 1.16M | 20,025 B<br>2.95M / 881K | 588 -> 954 B |
| **dsPIC33A (XC-DSC)** | cycles | 5,868 B<br>5.70M / 5.24M | 5,028 B<br>2.29M / 2.16M | 5,724 B<br>1.37M / 1.28M | 7,928 B<br>1.37M / 651K | 10,976 B<br>1.16M / 411K | 13,320 B<br>1.13M / 353K | 16,396 B<br>1.13M / 320K | 816 -> 916 B |
| **MIPS32 (PIC32, XC32)** | insns | 3,620 B<br>5.38M / 4.93M | 3,756 B<br>2.99M / 2.78M | 5,172 B<br>1.46M / 1.35M | 7,792 B<br>1.46M / 690K | 11,700 B<br>1.29M / 453K | 14,036 B<br>1.27M / 393K | 17,092 B<br>1.27M / 351K | 608 -> 796 B |
| **RISC-V (RV32IMAC)** | insns | 2,308 B<br>4.80M / 4.41M | 2,643 B<br>3.26M / 3.03M | 3,260 B<br>1.87M / 1.73M | 5,542 B<br>1.87M / 896K | 9,438 B<br>1.65M / 578K | 11,124 B<br>1.64M / 502K | 14,682 B<br>1.63M / 448K | 532 -> 840 B |
| **RISC-V (RV64IMAC)** | insns | 2,360 B<br>1.64M / 1.52M | 2,243 B<br>1.05M / 984K | 2,546 B<br>581K / 545K | 4,858 B<br>581K / 289K | 7,526 B<br>531K / 209K | 9,220 B<br>527K / 185K | 12,474 B<br>526K / 173K | 600 -> 912 B |
| **ARM64 (AArch64)** | insns | 3,408 B<br>579K / 549K | 2,528 B<br>322K / 304K | 3,864 B<br>280K / 261K | 7,256 B<br>279K / 134K | 9,084 B<br>277K / 111K | 15,392 B<br>275K / 93.5K | 139,812 B<br>275K / 75.5K | 496 -> 872 B |
| **x86-64 (`gcc -O2`)** | us | 4,268 B<br>136.1 / 128.5 | 3,972 B<br>50.9 / 45.7 | 4,356 B<br>45.2 / 40.2 | 7,474 B<br>45.2 / 21.2 | 15,837 B<br>35.5 / 10.8 | 41,086 B<br>20.5 / 7.2 | 169,694 B<br>20.6 / 4.7 | 768 -> 1,940 B |
| **x86-64 (`-mbmi2 -madx`)** | us | 4,268 B<br>132.2 / 124.9 | 3,924 B<br>41.1 / 37.1 | 4,476 B<br>37.2 / 33.3 | 7,554 B<br>36.8 / 16.3 | 12,794 B<br>35.4 / 10.8 | 18,082 B<br>34.9 / 9.4 | 141,490 B<br>35.0 / 8.8 | 720 -> 1,312 B |
| **x86-64 (`-march=icelake-client`)** | us | 4,251 B<br>132.3 / 125.7 | 4,083 B<br>45.8 / 41.7 | 4,283 B<br>41.8 / 37.7 | 7,249 B<br>40.6 / 18.1 | 13,103 B<br>38.7 / 11.6 | 29,507 B<br>20.7 / 7.3 | 158,897 B<br>20.7 / 4.7 | 736 -> 2,108 B |

*Each cell shows standalone code size (`uECC.o` `.text` + `.rodata`, or full-image program space on PIC18/PIC24/dsPIC33A) and `ECDH / KeyGen` time. On `x86-64 (gcc -O2)`, `L4+` automatically dispatches to `BMI2+ADX` and `AVX-512 IFMA` via `uECC_X64_RUNTIME_DISPATCH=1`; `x86-64 (-mbmi2 -madx)` is measured with `-DuECC_X64_RUNTIME_DISPATCH=0`.*

---

## 7. Opt-In Ed25519 Benchmarks (`L0`–`L6`)

Measured with `uECC_SUPPORTS_ed25519=1` (built-in constant-time SHA-512, all other curves disabled, `uECC_CONSTANT_TIME=0`, 32-byte message). Ed25519 shares the `F_{2^255-19}` assembly kernels, SafeGCD inversion, and signed Niels fixed-base comb (`uECC_X25519_COMB`) directly with X25519, and uses on-the-fly wMOF (or half-size lattice-reduced) double scalar multiplication for signature verification:

* **L0–L2:** Zero comb tables (`uECC_X25519_COMB=0`), minimal single-point verify (`wB=2`, `wA=2`), and compact SHA-512 on AVR/PIC18 (`uECC_SHA_COMPACT=1`), MSP430/PIC24 (`2`), and 32-bit targets (`3`).
* **L3:** Adds 8-point `uECC_X25519_COMB=1` (`~3x` faster KeyGen & Sign), `uECC_ED25519_VERIFY_WB=4` (`+288–358 B` ROM, `+0 B` RAM), and transitions 32-bit targets from `uECC_SHA_COMPACT=3` to `0` (plus `uECC_ARM64_SHA_ASM=1` on AArch64 and `uECC_EMBEDDED_SHA_ASM=1` on MSP430).
* **L4:** Expands to 16-point comb (`COMB=2`), `wA=3` (`{-A, -3A}`), unrolled / fused `F_{2^255-19}` multiplication, `SAFEGCD=1` (32/64-bit), native SHA-512 on PIC24, and AVX2+BMI2 SHA-512 + half-size verify on x86-64.
* **L5:** Expands to 32-point `t4T4` comb (`COMB=3`; `COMB=6` on desktop), `wB=5` (`{1..15}B`), half-size verify on AArch64, and fused `ASM_ADDSUB` (ARM32/Thumb-2, AVR, PIC18/PIC24/dsPIC33A; MSP430/MIPS32/RISC-V at `L6`).
* **L6:** Expands to 64-point comb (`COMB=6`, standalone Curve25519 only; desktop 0-doubling tables + AVX-512 IFMA on x86-64 / ARM64), `wB=6` (desktop `wB=8`), `wA=4`, half-size verify on ARM/RISC-V/MSP430/MIPS32, and `SAFEGCD=2` on 8/16-bit and Thumb-1 targets.

Ed25519 secret-path inversions (`uECC_ed25519_public_key()`, `uECC_ed25519*_sign*()`) always use constant-time Fermat or constant-time SafeGCD inversion even when `uECC_CONSTANT_TIME=0`. With `uECC_CONSTANT_TIME=1`, they achieve verified **0-cycle / 0-instruction spread** across all 20 verified targets (`L1`–`L6`).

| Architecture | Unit | L0 | L1 | L2 *(default)* | L3 | L4 | L5 | L6 *(max)* | Peak RAM (L2 -> L6) |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **ARM Cortex-M4** | icount | 6,380 B<br>6.30M / 6.39M / 5.53M | 6,124 B<br>5.01M / 5.04M / 4.40M | 7,128 B<br>746K / 779K / 633K | 8,688 B<br>234K / 267K / 578K | 11,724 B<br>179K / 212K / 520K | 13,260 B<br>163K / 196K / 520K | 18,416 B<br>160K / 193K / 444K | 916 -> 1,544 B |
| **ARM Cortex-M3** | icount | 6,400 B<br>6.30M / 6.39M / 5.53M | 6,152 B<br>5.01M / 5.04M / 4.40M | 7,656 B<br>1.45M / 1.49M / 1.27M | 9,224 B<br>433K / 466K / 1.16M | 12,236 B<br>285K / 318K / 954K | 13,932 B<br>252K / 285K / 948K | 19,084 B<br>232K / 265K / 784K | 916 -> 1,560 B |
| **ARM Cortex-M0+** | icount | 6,324 B<br>23.1M / 23.3M / 20.6M | 6,224 B<br>10.4M / 10.6M / 9.26M | 6,920 B<br>8.07M / 8.19M / 6.85M | 10,008 B<br>1.40M / 1.47M / 3.86M | 12,144 B<br>989K / 1.06M / 3.59M | 13,684 B<br>868K / 940K / 3.59M | 18,796 B<br>761K / 832K / 2.92M | 1,012 -> 1,732 B |
| **AVR (ATmega2560)** | cycles | 12,526 B<br>163.6M / 165.7M / 145.8M | 12,113 B<br>62.4M / 64.4M / 55.3M | 12,477 B<br>55.8M / 57.8M / 47.4M | 14,512 B<br>15.0M / 17.0M / 41.7M | 21,118 B<br>6.07M / 6.62M / 19.3M | 26,098 B<br>4.85M / 5.40M / 16.2M | 34,144 B<br>3.72M / 4.26M / 14.6M | 879 -> 1,286 B |
| **MSP430 (MPY32)** | cycles | 8,548 B<br>70.8M / 72.3M / 63.2M | 7,966 B<br>15.4M / 16.8M / 13.5M | 9,034 B<br>11.2M / 12.6M / 9.93M | 10,672 B<br>3.19M / 3.40M / 8.88M | 13,730 B<br>2.23M / 2.48M / 6.98M | 17,554 B<br>1.87M / 2.12M / 6.01M | 25,460 B<br>1.58M / 1.82M / 5.07M | 870 -> 1,446 B |
| **MSP430 (MPY16)** | cycles | 8,548 B<br>68.5M / 70.0M / 61.2M | 7,910 B<br>25.4M / 26.8M / 22.5M | 8,782 B<br>22.0M / 23.4M / 19.6M | 11,324 B<br>5.09M / 5.31M / 18.1M | 14,828 B<br>3.66M / 3.87M / 12.1M | 17,840 B<br>3.31M / 3.53M / 10.1M | 27,296 B<br>2.24M / 2.45M / 8.26M | 870 -> 1,448 B |
| **MSP430 (SW mult)** | cycles | 8,726 B<br>524.0M / 526.6M / 465.2M | 8,162 B<br>110.2M / 111.9M / 98.6M | 9,206 B<br>95.3M / 96.9M / 81.0M | 11,122 B<br>25.1M / 25.5M / 75.7M | 13,680 B<br>14.4M / 14.7M / 50.4M | 17,818 B<br>11.7M / 12.0M / 43.3M | 26,526 B<br>7.88M / 8.18M / 34.8M | 870 -> 1,570 B |
| **PIC18 (XC8)** | cycles | 16,272 B<br>555.3M / 559.5M / 495.6M | 14,734 B<br>53.4M / 54.0M / 47.3M | 15,982 B<br>48.4M / 49.0M / 41.4M | 17,450 B<br>13.4M / 14.0M / 37.8M | 22,136 B<br>6.84M / 7.39M / 21.9M | 27,710 B<br>5.37M / 5.92M / 18.4M | 36,920 B<br>4.22M / 4.77M / 16.8M | 1,457 -> 1,909 B |
| **16-bit PIC (PIC24/dsPIC)** | cycles | 11,757 B<br>27.0M / 27.4M / 24.0M | 11,055 B<br>10.5M / 10.9M / 9.27M | 12,309 B<br>9.50M / 9.89M / 8.39M | 14,184 B<br>2.88M / 3.26M / 7.74M | 19,530 B<br>1.43M / 1.57M / 4.35M | 24,696 B<br>1.23M / 1.36M / 4.00M | 32,256 B<br>945K / 1.08M / 3.59M | 1,038 -> 1,452 B |
| **dsPIC33A (XC-DSC)** | cycles | 14,092 B<br>9.18M / 9.34M / 8.14M | 12,460 B<br>3.73M / 3.87M / 3.27M | 13,424 B<br>2.32M / 2.46M / 2.04M | 15,688 B<br>677K / 729K / 1.84M | 19,288 B<br>437K / 488K / 1.52M | 21,856 B<br>379K / 430K / 1.46M | 25,724 B<br>346K / 397K / 1.39M | 1,168 -> 1,520 B |
| **MIPS32 (PIC32, XC32)** | insns | 13,376 B<br>8.64M / 8.79M / 7.67M | 12,476 B<br>5.00M / 5.13M / 4.37M | 14,828 B<br>2.46M / 2.60M / 2.15M | 16,280 B<br>711K / 756K / 1.94M | 21,352 B<br>475K / 520K / 1.62M | 24,280 B<br>414K / 459K / 1.53M | 31,372 B<br>372K / 417K / 1.38M | 1,008 -> 1,616 B |
| **RISC-V (RV32IMAC)** | insns | 8,488 B<br>7.79M / 7.94M / 6.89M | 8,194 B<br>5.29M / 5.44M / 4.63M | 9,650 B<br>3.14M / 3.29M / 2.76M | 11,344 B<br>919K / 971K / 2.50M | 15,626 B<br>600K / 647K / 2.20M | 17,172 B<br>524K / 570K / 2.20M | 23,038 B<br>470K / 516K / 1.76M | 996 -> 1,604 B |
| **RISC-V (RV64IMAC)** | insns | 8,388 B<br>2.66M / 2.69M / 2.34M | 8,176 B<br>1.72M / 1.75M / 1.50M | 8,958 B<br>996K / 1.02M / 868K | 10,524 B<br>302K / 330K / 796K | 13,620 B<br>222K / 248K / 724K | 15,166 B<br>198K / 224K / 725K | 21,868 B<br>186K / 211K / 592K | 1,000 -> 1,768 B |
| **ARM64 (AArch64)** | insns | 10,868 B<br>919K / 934K / 801K | 9,869 B<br>636K / 650K / 559K | 15,624 B<br>473K / 487K / 412K | 15,944 B<br>144K / 158K / 394K | 19,428 B<br>121K / 135K / 356K | 30,236 B<br>103K / 117K / 289K | 155,444 B<br>83.8K / 98.0K / 262K | 1,304 -> 2,216 B |
| **x86-64 (`gcc -O2`)** | us | 14,482 B<br>211.9 / 214.2 / 174.4 | 13,882 B<br>90.2 / 90.4 / 84.4 | 17,186 B<br>70.1 / 71.3 / 64.2 | 18,106 B<br>21.9 / 23.4 / 61.0 | 35,063 B<br>11.8 / 12.1 / 36.8 | 75,911 B<br>7.5 / 8.3 / 24.7 | 220,175 B<br>5.0 / 5.9 / 21.8 | 1,224 -> 5,516 B |
| **x86-64 (`-mbmi2 -madx`)** | us | 14,482 B<br>205.8 / 207.5 / 168.5 | 13,890 B<br>70.6 / 71.9 / 65.6 | 17,122 B<br>54.2 / 55.4 / 49.8 | 18,050 B<br>17.2 / 18.4 / 47.4 | 30,394 B<br>11.6 / 12.6 / 36.6 | 34,882 B<br>10.0 / 11.1 / 35.5 | 159,410 B<br>9.5 / 10.6 / 32.9 | 1,240 -> 2,640 B |
| **x86-64 (`-march=icelake-client`)** | us | 13,726 B<br>206.0 / 207.3 / 170.3 | 13,486 B<br>82.7 / 83.6 / 77.4 | 16,878 B<br>60.7 / 62.2 / 56.9 | 18,018 B<br>19.2 / 20.5 / 54.0 | 31,099 B<br>12.2 / 13.0 / 41.9 | 61,915 B<br>7.6 / 8.4 / 23.1 | 206,515 B<br>5.1 / 5.9 / 21.8 | 1,352 -> 3,644 B |

*Each cell shows standalone code size (`uECC.o` `.text` + `.rodata`, or full-image program space on PIC18/PIC24/dsPIC33A) and `KeyGen / Sign(pk) / Verify` time on a 32-byte message (`uECC_ed25519_sign()`, which recomputes the public key from the 32-byte seed, takes ~`KeyGen + Sign(pk)`).*

---

## 8. Intentionally Unimplemented & Removed Optimizations

To avoid repeating dead-end experiments or re-introducing dominated code paths, this section records optimizations that were either **implemented, benchmarked, and removed** or **evaluated and intentionally never implemented** across the `L0`–`L6` Pareto sweeps.

### 8A. Implemented, Benchmarked, and Removed

| Optimization / Macro | Targets / Scope | Measured Impact & Why Removed |
| --- | --- | --- |
| **`uECC_ARM_MVE`** (`asm_arm_mve.inc`) | ARMv8.1-M Helium MVE (Cortex-M55 / M85) | `+4.0–9.9%` faster and `-272..-400 B` smaller (`mc5 +88 B`), `CT=1` `spread=0`, **but** sets `CONTROL.FPCA=1` (`+68 B` lazy/eager ISR stack frame on every interrupt), forcing it to remain opt-in (`0` at all `L1`–`L6`). Removed (`~2.4K LOC`) because the niche MVE-only + opt-in-only footprint was not justified. |
| **`uECC_ARM_VFP_CACHE`** | Cortex-M4F / M33F / ARMv7-A VFP | Caches field operands in `s0`–`s31` to reduce SRAM traffic on high-wait-state parts, **but** adds `vmov` + exit-wipe instruction overhead (`-1.0%..-4.2%` QEMU `-icount`), sets `CONTROL.FPCA=1` (`+68 B` ISR stack frame), and was never enabled at `L1`–`L6` (`~1.8K LOC`). |
| **`uECC_X25519_X64_AVX2`** (`asm_x25519_x64_avx2.inc`) | x86-64 (pre-Broadwell Haswell without ADX) | 4-way `vpmuludq` radix-`2^25.5` `fe25519` engine gave `+10.2–12.3%` only on Haswell (2013–2014) CPUs lacking `BMI2+ADX`, **regressed** modern `ADX` non-IFMA CPUs (Skylake, Zen 1–3) by `-4.3%..-9.2%`, went unused on `AVX-512 IFMA`, and added `+27–35 KB` code, `+4.9–6.7 KB` RAM, and `~2.2K LOC`. |
| **`uECC_X64_K256_5X52`** (`asm_x64_k256_5x52.inc`) | x86-64 (pre-Broadwell Haswell without ADX) | Scalar `5×52` `secp256k1` engine gave `+8.4–12.4%` only on non-ADX Haswell, **regressed** all Broadwell+/Zen+ `ADX` CPUs by `-6.1%..-9.7%` (up to `-19.2%` in `qcount`), and added `+23–43 KB` code and `~1.8K LOC`. |
| **`uECC_X64_P384_MONT`** (`asm_x64_p384.inc`) | x86-64 (`secp384r1`, `brainpoolP384r1`) | Scalar sparse-Montgomery P-384 CIOS gave at most `+2.0%` (`bp384`) / `+0.4%..-0.4%` (`p384`) on non-ADX Haswell, **regressed** `ADX` non-IFMA `p384` by `-2.65%..-3.10%`, went unused on `AVX-512 IFMA`, and added `+27.8 KB` code (`p384`) and `~1.2K LOC`. |
| **`uECC_RV_REDUNDANT`** (`asm_x25519_riscv_51.inc`) | RISC-V RV64IM (`X25519`, `Ed25519`) | Radix-`2^51` (`5×51`) Curve25519 backend was dominated by 4×64 fused assembly on `RV64IM`: only `+0.39–0.74%` composite at `L6` while **regressing** KeyGen (`-2.0%`) and Sign (`-1.7%`), at a cost of `+2.85–4.80 KB` ROM, `+312–1,472 B` RAM, and `~1.6K LOC`. |
| **`uECC_MODINV_PUB_BINARY`** | All targets (separate public binary-GCD alongside SafeGCD) | Superseded by `uECC_SAFEGCD_VT=1` (and `SAFEGCD=0` when `CT=0`). Strictly slower on `msp430_sw` `CT=0` (`-3.1%..-3.5%`), PIC24/dsPIC33A/AVR (`-0.4%..-1.6%`), and 64-bit desktop (`-1.1%..-6.8%`); only helped one narrow `msp430_sw` single-curve `CT=1` case (`+1.23%`, `+416 B`) while overflowing MSP430F5529 48 KiB ROM in `mc5 CT=1`. |
| **`uECC_MODN_MULT=1`** | All targets (runtime `1/n mod R` Montgomery mod-`n`) | Strictly dominated on all 3 axes (`-0.08%..-0.33%` slower, `+6..+966 B` larger on nearly all targets, `+32 B` RAM) by `uECC_MODN_MULT=2` (precomputed `1/n mod R`) and `uECC_MODN_MULT=0` (word-serial C at `L1`). Now rejected with `#error`. |
| **`uECC_VERIFY_METHOD=1` (Solinas JSF) & `=2` (4-bit wNAF)** | All targets (Weierstrass `uECC_verify()`) | Strictly slower than `uECC_VERIFY_METHOD=3` (`-0.9%..-7.6%` at `L6`). Their only historical niche (zero verify ROM table) is strictly dominated by `uECC_VERIFY_METHOD=3` + `uECC_VERIFY_COMB_REUSE=1` (faster, zero extra verify ROM, lower RAM). Both now rejected with `#error`. |
| **`uECC_MULT_WINDOW=3`** | All targets (3-bit signed window `uECC_shared_secret()`) | Strictly dominated by Hamburg's `8M+3S+7A` complete Co-Z ladder (`uECC_MULT_WINDOW=0`) in both speed (`+0.75%..+5.19%` faster) and ECDH stack RAM (`-260..-699 B`). Now rejected with `#error`. |
| **`uECC_X25519_COMB_AFFINE2`** | Curve25519 / Ed25519 (2-coord affine Niels comb tables) | Shrunk comb tables by 33% at the cost of extra `2*d*x*y` multiplications per step; only reached a single middle tier (`L4`) on a subset of targets and added `~2K LOC` across 18 files and duplicated tables. Removed in favor of standard 3-coord Niels tables. |
| **`uECC_X25519_COMB=4` (`t5T2`) & `=5` (`t4T8`)** | Curve25519 / Ed25519 fixed-base comb | `t5T2` (mode 4) was strictly dominated by `t4T4` (mode 3, same 32 pts, half the scan width); `t4T8` (mode 5) vs `t5T4` (mode 6, both 64 pts) differed by `< 1–2%` and duplicated 6 KB tables. Both modes removed and rejected with `#error`. |
| **`uECC_COZ_DBLU`** (`XYcZ_dblu`, `uECC_X64_P256_USE_DBLU`) | Weierstrass Co-Z ladder & x86-64 P-256 | Saved `~0.1–0.5%` on Co-Z ladder steps only while duplicating Jacobian doubling and assembly hooks across `uECC.c`, `curve-specific.inc`, and `asm_x64_p256*.inc`. |
| **Legacy Weierstrass point formulas (`uECC_HAMBURG_COZ=0`, `uECC_MADD_HMV=0`)** | All Weierstrass targets | Superseded unconditionally by Hamburg's `8M+3S+7A` complete Co-Z ladder (`XYcZ_add` retained for windowed mult / verify / decompress) and Hankerson-Menezes-Vanstone `7M+4S` mixed addition (`madd-2004-hmv`). |
| **`uECC_COMB_SELECT_FAST=1`** | All Weierstrass targets (unrolled portable C comb scan) | Narrow middle ground between portable loop (`0`) and inline assembly scan (`2`), used only on legacy non-asm intermediate tiers. Removed and rejected with `#error`. |
| **Untwisted Montgomery Brainpool (`uECC_BRAINPOOL_TWIST=0` at `L1+`)** | `brainpoolP256r1` / `brainpoolP384r1` | `a = -3` isomorphic twist is always smaller and faster than generic-`a` doubling at `L1–L6`; untwisted `L0` generic-`a` path is preserved, while untwisted Montgomery tables and AVX-512/x86-64 generic-`a` kernels (`~6K LOC`) were removed. |
| **Dead Weierstrass & Ed25519 table variants (`t4T4`, `t5T1`, P-256 non-Mont `t5`/`verify`, `ED25519_VERIFY_WB=7`)** | `comb_tables.inc`, `verify_tables.inc`, `x64_desktop_tables.inc` | Dominated or unreachable table shapes (`t5T1` dominated by `t4T2`; `t4T4` replaced by same-size 32-pt `t5T2`; `wB=7` unused between `wB=6` and desktop `wB=8`; `secp256r1` uses Montgomery whenever `TEETH=5` or standalone `verify_G` is active). Removed (`~19K LOC`) and guarded with `#error`. |
| **Superseded MCU / ARM / SafeGCD fallbacks** | AVR, PIC18, PIC24, dsPIC33A, MSP430, MIPS, Cortex-M4, portable C `s62` | Removed pre-Karatsuba MCU mult/square (`uECC_MCU_KARATSUBA_PACK=0`), pre-NextGen Cortex-M4 `UMAAL` fallbacks (`uECC_ARM_M4_NEXTGEN=0`), superseded pre-`EMBEDDED_INV_OPT` MCU SafeGCD asm fallbacks, portable C `s62` SafeGCD (all 64-bit targets use native asm or `s30`), `uECC_X25519_ARM_FUSED` fallback, and MSP430 MPY16 / MIPS `uECC_MCU_X25519_FUSED` blocks (`~18K LOC`). |
| **Low-impact / always-on micro-toggles** | `uECC_MODN_GENERIC` (`L1+`), `uECC_MODHALF_SINGLE_PASS`, `uECC_SIZE_CLEANUPS=0`, `uECC_PIC18_ASM_CLEAR`, `uECC_MSP430_ASM_SET`, `uECC_PIC18_ASM_{CMP_UNSAFE,SET}`, `uECC_MSP430_ASM_ISZERO`, `uECC_ARM_SELC_MLA` | Either always enabled at `L1+` (made unconditional: `SIZE_CLEANUPS`, `PIC18_ASM_CMP_UNSAFE`/`SET`, `MSP430_ASM_ISZERO`, `ARM_SELC_MLA`), never enabled at any default level (`MODHALF_SINGLE_PASS`), or `< 0.5%` marginal single-tier tweaks (`PIC18_ASM_CLEAR`, `MSP430_ASM_SET`, `MODN_GENERIC` at `L1+`; `L0` generic `modMult` preserved). |
| **dsPIC33 / dsPIC33A DSP MAC (`40/72-bit` accumulators) & PIC24 `DO` backends** | 16-bit PIC / dsPIC33A | Removed to keep all PIC/dsPIC code strictly on standard integer ALU/multiplier instructions (`DO` is absent on PIC24F; DSP accumulators/CORCON modes introduce non-portable ISR context state). |
| **`uECC_VLI_NATIVE_LITTLE_ENDIAN`** | All targets | Removed because direct little-endian byte-array aliasing violates C strict-aliasing and alignment rules across architectures. Now rejected with `#error`. |

### 8B. Evaluated and Intentionally Never Implemented

| Candidate | Scope | Why Intentionally Omitted |
| --- | --- | --- |
| **On-the-fly cube-root `sha512_K` generator (`SZ-11`)** | Ed25519 / SHA-512 `L1` | Saves `640 B` ROM by computing the 80 SHA-512 round constants dynamically, but violates the `>= 0.50x L1` speed floor on multi-block messages (`~0.44x L1` at 2 KB, `~0.06x–0.21x` at 10 KB on Cortex-M4), while caching `K[80]` on stack blows RAM by `+640 B`. |
| **Ultra-slow code-size reductions** (L0 shift-and-subtract `mmod` at `L1`, 1-coord `x`-only comb tables, bit-serial Russian-peasant `modMult`) | All targets `L1` | All fall far below the `>= 0.50x L1` speed floor (`0.01–0.04x`, `0.20x`, and `0.03–0.08x L1` respectively). |
| **Standard (non-recoverable) ECDSA half-size verify** | All targets (`uECC_verify()`) | Unlike Ed25519 (`uECC_ED25519_HALFSIZE_VERIFY`) and recoverable ECDSA (`uECC_VERIFY_RECOVERABLE_HALFSIZE`), standard ECDSA signatures omit the sign of `y_R`, causing a 50% miss rate in a single `N/2`-bit pass that negates the speedup. |
| **Plantard modular multiplication** | Prime-field arithmetic | Designed for small single-word NTT moduli (`q < 2^31`); multi-limb CIOS, Solinas, and Crandall reductions dominate 160–384-bit ECC primes. |
| **RISC-V `Zbc` (`clmul`) & `Zbkx` (`xperm`)** | RISC-V | `Zbc` implements binary-field `GF(2)[x]` carryless multiplication (unused for prime fields `F_p`); `Zbkx` crossbar permutations are superseded by standard `Zbb` `rev8`. |
| **Empirically slower / larger MCU kernels** (AVR/PIC18 schoolbook P-256 CIOS, AVR 2nd-level Karatsuba squaring, MIPS32 256-bit Karatsuba, TweetNaCl `int64_t[16]` `fe25519`) | AVR, PIC18, MIPS32, 8/16-bit | Benchmarked slower and/or larger than the existing separated Karatsuba + 96-bit block reduction (AVR/PIC18), schoolbook `maddu` (MIPS32), and native word-size `fe25519` kernels. |
| **Cortex-M3 software-emulated `UMULL` CT workaround & AArch64 `FEAT_DIT` runtime toggle** | Cortex-M3, AArch64 v8.4+ | Cortex-M3 `UMULL`/`UMLAL` early-termination timing behavior is documented as a hardware caveat rather than worked around via a separate slow software-multiply backend; `PSTATE.DIT` management on AArch64 is left to the OS / caller. |
