# micro-ecc Optimization Reference

This document covers the internal design of `uECC_OPTIMIZATION_LEVEL` (`0`–`6`, default `2`), every compile-time override macro in [optimization-levels.inc](optimization-levels.inc), high-RAM / opt-in trade-offs, and full measured benchmarks across all 13 supported target families.

For general usage and a quick level overview, see [README.md](README.md).

---

## 1. Level Ladder Overview (`L0`–`L6`)

The `L0`–`L6` ladder was restacked from a global Pareto sweep (`%ΔCode / %Avg4Speed`) across the 10 original embedded targets in both single-curve (`secp256r1`) and all-5-curve (`mc5`) builds, subject to three design constraints:

1. **Monotonic size, speed, and RAM tiers:** Code size and overall speed improve strictly at every step `L1 -> L6` on all 13 targets. Peak RAM stays low at `L1`–`L3`, steps to medium at `L4`–`L5`, and reaches high RAM only at `L6` (zero mid-ladder RAM cliffs from `uECC_VERIFY_METHOD=2`).
2. **Curve-aware defaults (`uECC_MULTI_CURVE`, `uECC_ONLY_SECP*`):** Multi-curve builds defer large per-size unrolled multiplication (`L4 -> L5` on MSP430, PIC18, and PIC24), cap the default fixed-base comb at 32 points (64-point `t5T4` is single-curve `L6` only), keep `secp256k1` GLV opt-in, and cap `msp430_sw` `mc5` `L6` at `uECC_VERIFY_G_WINDOW=4` so `uECC_CONSTANT_TIME=1` stays within MSP430F5529's 48 KB small-model ROM.
3. **Even multiplicative step spacing:** Across those 10 embedded targets, geometric-mean Flash growth is ~`19.4%/step` (`secp256r1`) and ~`24.8%/step` (all 5 curves), with `uECC_OPTIMIZATION_LEVEL=2` kept as the backwards-compatible zero-table, minimal-RAM default. Single-curve Weierstrass builds automatically specialize at compile time (`uECC_SINGLE_CURVE`: direct curve-parameter/reduction dispatch and constant curve dimensions, with zero function pointers in `struct uECC_Curve_t`), while all builds use direct `curve_id` dispatch for doubling/`x_side`/`mod_sqrt` so `--gc-sections` strips unused helpers and pull in zero `libc` `memset`/`memcpy` dependencies.

| Level | Role | RAM Tier | Typical `secp256r1` Speed vs. L1 |
| :---: | --- | --- | ---: |
| **L0** | Pure C generic bit-by-bit reduction (no assembly) | Low | `0.01x–0.04x` |
| **L1** | Minimal looped assembly + tiny zero-RAM PIC18 helpers (`cmp_unsafe`, `set`) | Lowest | `1.0x` |
| **L2** *(default)* | Fast core assembly (`uECC_ASM_MMOD`), `P256_MONT` (except MSP430 SW), looped squaring, 0 comb tables | Lowest (`<= L1` on 10/12 embedded/RISC-V) | `1.3x–6.3x` |
| **L3** | 8-point signed fixed-base comb (`t4T1`) + fast comb selection (+ Cortex-M4 / RISC-V multi-curve fused P-256 & Cortex-M4 `mc` `MODN_MULT=2`) | Low (`-80..+102 B` vs. L2) | `2.2x–9.6x` |
| **L4** | 16-point comb (`t4T2`), `SAFEGCD=1+VT` (32/64-bit), unrolled mult (`1c` + Thumb-1/AVR/MIPS `mc`), JSF verify (`VM=1`) on MSP430, `mc` PIC18/PIC24 & generic C | Low -> Medium | `2.8x–12.4x` |
| **L5** | 32-point comb (`t4T4`/`t5T2`), wMOF verify (`VM=3`, `wG=4`, `wQ=4`), no-final-inversion (`uECC_ASM_MULT_UNROLL=1` enters here for `mc` MSP430/PIC18/PIC24) | Medium | `3.2x–14.0x` |
| **L6** | `MULT_WINDOW=4`, wMOF `wG=5` (`wG=4` on `msp430_sw mc` and `k256` GLV), unrolled squaring, 64-point comb (`t5T4`, single-curve only), `secp256k1` GLV (`k256`-only) | High | `3.6x–15.5x` |

---

## 2. Compile-Time Macro Reference

Every macro below can be overridden with `-D<macro>=<value>` when compiling `uECC.c`. Most defaults live in [optimization-levels.inc](optimization-levels.inc) (top-level feature defaults live in [uECC.h](uECC.h), and target-specific DSP/ADX defaults in `asm_pic24.inc`, `asm_dspic33a.inc`, and `asm_x64.inc`).

### 2A. Assembly Implementation Tier Macros

All `asm_*.inc`, `curve-specific.inc`, `modinv.inc`, and `uECC.c` checks are decoupled from `uECC_OPTIMIZATION_LEVEL` (beyond `== 0` vs. `>= 1`) via these macros:

| Macro | Values | Meaning |
| --- | --- | --- |
| `uECC_ASM_MMOD` | `0`, `1`, `2` | Fast reduction mod `p`: `0` = C reductions, `1` = constant-time asm reductions, `2` = larger unrolled `secp256k1` asm reduction (PIC18). |
| `uECC_MMOD_COMPACT` | `0`, `1` | When `uECC_ASM_MMOD == 0` and `uECC_CONSTANT_TIME == 0` on 32-bit targets, selects smaller variable-time C fast reductions (ARM L1). |
| `uECC_MODN_GENERIC` | `0`, `1` | Uses generic shift-and-subtract `uECC_vli_modMult()` mod `n` instead of Montgomery multiplication mod `n` (always `1` at L0; `1` on ARM L1 when `CT=0`). |
| `uECC_ASM_MULT_UNROLL` | `0`, `1` | Enables fully unrolled / Karatsuba assembly `mult` and `square` per enabled curve size instead of compact looped assembly. |
| `uECC_ASM_ADDSUB_UNROLL` | `0`, `1` | Enables unrolled assembly `add` / `sub` (and `rshift1` on ARM/MSP430; `modAdd`/`modSub` on PIC24) per enabled curve size. |
| `uECC_ASM_MODADDSUB` | `0`, `1` | Enables fused / unrolled assembly `modAdd` and `modSub` (ARM/Thumb-2, AVR/MSP430 with `ADDSUB_UNROLL`, MIPS, dsPIC33A with `MULT_UNROLL && CT=1`). |
| `uECC_AVR_UNROLL_MISC` | `0`, `1` | AVR: unrolled assembly `clear`, `set`, and `rshift1` (default `L >= 6`). |
| `uECC_S14_FAST` | `0`, `1` | `uECC_SAFEGCD == 2`: dynamically shrinks `f`/`g` length on 8/16-bit targets and uses a faster AVR inner loop (default `L >= 4`). |

### 2B. Algorithmic, Table & Helper Macros

| Macro | Values | Meaning & Default Policy |
| --- | --- | --- |
| `uECC_P256_MONTGOMERY` | `0`, `1` | Constant-time Montgomery reduction for `secp256r1` (zero-multiply 96-bit block reduction on 8/16/32-bit; 64-bit word reduction on 64-bit asm). Public APIs stay in standard representation. Default `1` at `L >= 1` on dsPIC33A/RV64IM(C)/generic C, `L >= 5` (`1c`) / `L >= 6` (`mc`) on MSP430 SW, `L >= 2` elsewhere. |
| `uECC_USE_MONT_REDC` | `0`, `1` | Constant-time generic Montgomery reduction (`uECC_vli_mont_redc`, plus fused CIOS `uECC_vli_mont_mult` on ARM UMAAL 256-bit, x86-64 asm 256-bit, and 64-bit `__int128`). Auto `1` at `L >= 1` whenever `brainpoolP256r1` or `brainpoolP384r1` is enabled (0 bytes when disabled). |
| `uECC_SQUARE_FUNC` | `0`, `1` | Dedicated squaring routine. On AVR, MSP430 SW, PIC18, and PIC24, looped squaring is enabled at `L2+`, temporarily disabled when unrolled multiplication first enters, and re-enabled (unrolled) one level higher (two levels higher on AVR multi-curve: disabled at `L4`–`L5`, re-enabled at `L6`). Kept `0` on ARM UMAAL `secp160r1`-only builds. |
| `uECC_SAFEGCD` | `0`, `1`, `2` | Modular inversion: `0` = binary extended Euclidean (VT), `1` = 30-bit-limb safegcd (32/64-bit; `#error` on AVR/PIC18), `2` = 14-bit-limb safegcd (8/16-bit & Thumb-1). Forced to `1` or `2` when `uECC_CONSTANT_TIME=1` at `L >= 1` (Weierstrass); standalone Curve25519 (X25519/Ed25519) enables `1` at `L >= 4` (32/64-bit) and `2` at `L >= 6` (8/16-bit & Thumb-1). |
| `uECC_SAFEGCD_VT` | `0`, `1` | Variable-time early-exit `divsteps_var` for public-data inversions (Verify, window normalization) and RNG-blinded Weierstrass inversions when `CT=0`. Unblinded secret inversions (X25519/Ed25519, and all secret inversions when `CT=1`) always remain strictly constant-time; defaults to `0` for standalone Curve25519 (`#error` if forced on standalone X25519). |
| `uECC_MODINV_PUB_BINARY` | `0`, `1` | Uses binary Euclidean inversion for public data when `uECC_SAFEGCD != 0` (default `1` on Weierstrass MSP430 SW at `L >= 2` when `uECC_SAFEGCD == 2` and `uECC_SAFEGCD_VT=1`). |
| `uECC_FIXED_BASE_COMB` | `0`, `1`, `2`, `3` | Signed fixed-base comb for generator `G`: `0` = off, `1` = 1 table, `2` = 2 tables, `3` = 4 tables (`2^(c-1)` tables). |
| `uECC_COMB_TEETH` | `4`, `5` | Teeth per comb table: `4` = 8 pts/table (`512 B` per 256-bit table), `5` = 16 pts/table (`1024 B`). Note: `t4T2` (2x8 = 16 pt) strictly beats `t5T1` (1x16) on all non-AVR targets. |
| `uECC_COMB_SELECT_FAST` | `0`, `1`, `2` | Constant-time comb table scan: `0` = baseline portable loop, `1` = unrolled portable C, `2` = inline assembly scan (AVR and PIC18 always use inline asm for both 4 and 5 teeth regardless of this macro). |
| `uECC_ARM_SELC_MLA` | `0`, `1` | ARM32/Thumb-2 (Weierstrass `uECC_COMB_SELECT_FAST=2` and X25519/Ed25519 comb): uses `MUL`/`MLA` instead of `AND`/`ORR` (default `L >= 3` on ARM32/Thumb-2). |
| `uECC_MULT_WINDOW` | `0`, `3`, `4` | Constant-time variable-base scalar mult (`uECC_shared_secret()`): `0` = Co-Z Montgomery ladder, `3` = 3-bit signed window (`{3P..7P}`), `4` = 4-bit signed window (`{3P..15P}`). Kept `0` on ARM32/Thumb-2 `secp160r1`-only builds; defaults to `3` at `L6` on PIC18 with 384-bit curves (`4` exceeds the 256 B RAM bank limit). |
| `uECC_PTR_SWAP` | `0`, `1` | Constant-time pointer XOR swaps in the Weierstrass Co-Z Montgomery ladder (`uECC_MULT_WINDOW == 0`) and `regularize_k()` instead of word-level `ct_cswap()`, and master default for `uECC_X25519_PTR_SWAP`. Enabled by default **only on cacheless MCUs** (`AVR`, `MSP430`, `PIC18`, `PIC24`, `dsPIC33A`, ARM M-profile Thumb/Thumb-2); always `0` by default on cached CPUs (`x86_64`, `x86`, `arm64`, ARM Cortex-A/R & ARM7/9/11, `mips`, `riscv32`, `riscv64`, `arch_other`). Override `-DuECC_PTR_SWAP=0` for cached M-profile cores (e.g. Cortex-M7/M55/M85). |
| `uECC_VERIFY_METHOD` | `0`, `1`, `2`, `3` | `uECC_verify()` multi-scalar mult: `0` = binary Shamir, `1` = Solinas JSF (0 ROM tables), `2` = interleaved 4-bit wNAF (0 ROM tables, **strictly opt-in** due to high RAM), `3` = interleaved left-to-right wMOF (ROM `G` table + RAM `Q` table, ~430–545 B less stack than `2`). |
| `uECC_VERIFY_G_WINDOW` | `4`..`8` | `G` ROM table width for `uECC_VERIFY_METHOD=3` (`2^(W-2)` affine points per curve). Default `4` at `L <= 5` (and `L6` on `msp430_sw mc` and `k256` GLV), `5` at `L6` elsewhere; `6..8` are opt-in. |
| `uECC_VERIFY_Q_WINDOW` | `3`..`5` | `Q` RAM table width for `uECC_VERIFY_METHOD=3` (`2^(W-2)-1` extra points on stack). Default `4` (`3` on PIC18 with 384-bit curves to stay within the 256 B RAM bank limit; `3` reduces RAM delta vs. `VM=0` to `-41..+80 B`). |
| `uECC_VERIFY_NO_FINAL_INV` | `0`, `1` | Checks Jacobian `X == r*Z^2` (or `(r+n)*Z^2`) mod `p` directly in `uECC_verify()`, avoiding the final `1/Z` inversion. |
| `uECC_MODN_MULT` | `0`, `1`, `2` | Montgomery mult mod `n`: `0` = word-serial C, `1` = full-width via `uECC_vli_mult()`, `2` = full-width with precomputed `1/n mod R` (`21–48 B` ROM/curve). On ARM UMAAL, `2` adds `+0 B` in multi-curve builds (default `L >= 3`; `L >= 6` single-curve). Non-UMAAL ARM keeps `0`. |
| `uECC_ARM_P256_FUSED_MULTICURVE` | `0`, `1` | Enables fused `secp256r1` Montgomery mult/square in multi-curve ARM UMAAL builds (default `L >= 3`). |
| `uECC_ARM_P256_FUSED` | `0`, `1` | Enables fused `secp256r1` Montgomery mult/square (default at `L >= 2` when `uECC_ONLY_SECP256R1 || uECC_ARM_P256_FUSED_MULTICURVE`). |
| `uECC_ARM_SECP256K1_FUSED` | `0`, `1` | Stackless ARM Cortex-M4 `UMAAL` fused `secp256k1` field multiply/square with inline Crandall `2^32 + 977` reduction (`-10–13%` time, `-68–76 B` RAM). Default `1` at `L >= 2` when `uECC_ONLY_SECP256K1`, `L >= 5` in multi-curve. |
| `uECC_RV32_P256_FUSED`, `uECC_RV32_P256_FUSED_MULTICURVE` | `0`, `1` | Zero-stack RV32IM(C) CIOS fused `secp256r1` Montgomery multiply (`~6%` faster, `-76–80 B` RAM at `L2–L3`). Default `1` at `L >= 2` (`1c`) or `L >= 3` (`mc` via `_MULTICURVE`). |
| `uECC_RV64_P256_FUSED`, `uECC_RV64_P256_FUSED_MULTICURVE` | `0`, `1` | Zero-stack RV64IM(C) fused `secp256r1` Montgomery multiply/square (20 muls / 14 muls). Default `1` at `L >= 2` (`1c`) or `L >= 3` (`mc` via `_MULTICURVE`). |
| `uECC_X64_ASM` | `0`, `1` | x86-64 inline assembly (baseline `mulq`/`addq`/`adcq`/`cmov`, or `BMI2`+`ADX` `mulx`/`adcx`/`adox` when compiled with `-mbmi2 -madx`) for VLI, Montgomery, and curve-specific field kernels (`1.9x–4.1x` faster across all Weierstrass curves). Default `1` at `L >= 1` on `uECC_x86_64` (`uECC_WORD_SIZE == 8`, GNU asm). |
| `uECC_X64_USE_ADX` | `0`, `1` | `BMI2`+`ADX` (`mulx`/`adcx`/`adox`) paths inside `uECC_X64_ASM` (`asm_x64.inc`). Enabled automatically when `uECC_X64_ASM=1` and `__BMI2__ && __ADX__` (e.g. `-mbmi2 -madx` or `-march=native` on Broadwell+). |
| `uECC_SECP256K1_GLV` | `0`, `1` | `secp256k1` GLV endomorphism in `uECC_verify()`. Auto `1` at `L >= 6` when `uECC_ONLY_SECP256K1`; opt-in (`0`) otherwise. |
| `uECC_SECP256K1_GLV_ECDH` | `0`, `1` | Constant-time `secp256k1` GLV endomorphism in `uECC_shared_secret()` (requires `uECC_MULT_WINDOW != 0`). Auto `1` at `L >= 6` when `uECC_ONLY_SECP256K1`; opt-in (`0`) otherwise. |
| `uECC_PIC18_HELPERS` | `0`, `1` | Master override for `uECC_PIC18_ASM_CMP_UNSAFE` (`L >= 1`), `uECC_PIC18_ASM_SET` (`L >= 1`), `uECC_PIC18_ASM_ISZERO` (`L >= 2`), and `uECC_PIC18_ASM_CLEAR` (`L >= 5` `1c` / `L >= 6` `mc`). |
| `uECC_MSP430_HELPERS` | `0`, `1` | Master override for `uECC_MSP430_ASM_ISZERO` (`L >= 2` HWMULT, `L >= 5` SW) and `uECC_MSP430_ASM_SET` (`L >= 6` HWMULT). |
| `uECC_DBL_3M5S`, `uECC_MADD_HMV`, `uECC_SELW_TREE`, `uECC_MODHALF_SINGLE_PASS` | `0`, `1` | Low-level point-formula / selection selectors auto-tuned per target in `optimization-levels.inc`. |
| `uECC_PIC24_DSP` | `0`, `1` | **Opt-in** dsPIC30F/33F/33E/33C DSP engine (`__HAS_DSP__`). Non-reentrant (`64–68 B` static X/Y RAM for up to 256-bit curves, `96–100 B` with 384-bit curves), modifies `CORCON`/`DSRPAG`, clobbers `ACCA`/`ACCB`, may set `OA`/`OB`. |
| `uECC_DSPIC33A_DSP` | `0`, `1` | **Opt-in / experimental** dsPIC33A `MAC.L` DSP engine. Confirm unsigned 64->72-bit accumulator zero-extension on target silicon before production use. |
| `uECC_X25519_ASM_FE` | `0`, `1` | Per-architecture constant-time mod `2^255 - 19` assembly kernels for X25519. Default `1` whenever `uECC_ASM_MMOD >= 1` (and at `L >= 1` on PIC18, where assembly shrinks code by `-586 B`). |
| `uECC_X25519_ASM_HELPERS` | `0`, `1` | Target-specific constant-time assembly for `fe25519_add`, `fe25519_sub`, `fe25519_mul121665`, `fe25519_mul9`, `fe25519_cswap`, `fe25519_comb_select`, and MSP430 `MPY32` `reduce512`. Default: `L1` PIC18; `L2` PIC24/dsPIC33A/MIPS/RISC-V/MSP430-MPY32; `L3` ARM/AVR/MSP430-MPY16; `L5` MSP430-SW. |
| `uECC_X25519_ASM_ADDSUB` | `0`, `1` | Fused `fe25519_addsub(sum, diff, a, b)` computing `a + b` and `a - b` from a single load pass. Default: `L1` x86-64; `L5` ARM32/Thumb-2, AVR, PIC18/24/33A; `L6` MSP430, MIPS32, and RISC-V. |
| `uECC_X25519_FUSED_MUL` | `0`, `1` | Dedicated stackless / inline-reduced `fe25519_mul` and `fe25519_sq` assembly (ARM M4 `UMAAL`, ARM M3, ARM M0+ Thumb-1, RISC-V RV32IM/RV64IM, MSP430 `MPY32`, AVR unrolled `reduce512`). Default: `L2` (`1c`) / `L3` (`mc`) ARM32/Thumb-2 and RISC-V; `L4` Thumb-1, AVR, standalone MSP430-MPY32; `L5` multi-curve MSP430-MPY32. |
| `uECC_X25519_ARM_FUSED` | `0`, `1` | Fallback fused ARM32/Thumb-2 `fe25519_mul`/`fe25519_sq` when `uECC_X25519_FUSED_MUL == 0`. Default `1` at `L >= 2` (standalone Curve25519) or `L >= 3` (multi-curve). |
| `uECC_X25519_X64_ASM` | `0`, `1` | Baseline x86-64 inline assembly (`mulq`/`addq`/`adcq`/`cmovcq`, no ADX/BMI2 required) for X25519 field ops. Default `1` at `L >= 1` on `uECC_x86_64` (`uECC_WORD_SIZE == 8`, GNU asm). |
| `uECC_X25519_X64_ADX` | `0`, `1` | `BMI2`+`ADX` (`mulx`/`adcx`/`adox`) x86-64 X25519 field kernels (`-15%` ECDH). Enabled automatically when `__BMI2__ && __ADX__` (e.g. `-mbmi2 -madx` or `-march=native` on Broadwell+). |
| `uECC_X25519_CLAMP_TAIL` | `0`, `1` | Specializes RFC 7748 clamped top bit (`t = 254`, always `1`) and bottom three zero bits (`t = 2, 1, 0`, always `0`) in the Montgomery ladder. Default `1` at `L >= 5`. |
| `uECC_X25519_PTR_SWAP` | `0`, `1` | Constant-time pointer XOR swaps in the X25519 Montgomery ladder instead of copying 32-byte field elements (`-16..-236 B` code and `+0.5–4.8%` speed). Enabled by default **only when `uECC_PTR_SWAP=1`** (`L >= 2`, `L >= 3` PIC18); always `0` by default on cached CPUs (`x86_64`, `x86`, `arm64`, ARM Cortex-A/R & ARM7/9/11, `mips`, `riscv32`, `riscv64`, `arch_other`). Override `-DuECC_PTR_SWAP=0` (disables both Weierstrass and X25519) or `-DuECC_X25519_PTR_SWAP=0` for cached M-profile cores (e.g. Cortex-M7/M55/M85). |
| `uECC_X25519_COMB` | `0`..`6` | Fixed-base Ed25519 signed Niels comb table shared by `uECC_x25519_public_key()`, `uECC_x25519_make_key()`, `uECC_ed25519_public_key()`, and `uECC_ed25519_sign*()`: `0` = off (`L0–L2`), `1` = `t4T1` (8 pts, 768 B, `L3`), `2` = `t4T2` (16 pts, 1.5 KB, `L4`), `3` = `t4T4` (32 pts, 3.0 KB, 8-way scan, `L5` & multi-curve `L6`), `4` = `t5T2` (32 pts, 16-way, opt-in), `5` = `t4T8` / `6` = `t5T4` (64 pts, 6.0 KB, standalone Curve25519 `L6` — `t5T4` on M0+/M3/MSP430-MPY16/SW/MIPS, `t4T8` elsewhere). |
| `uECC_X25519_USE_SAFEGCD` | `0`, `1` | Uses `uECC_vli_modInv()` (`uECC_SAFEGCD == 1` or `2`) instead of the constant-time Fermat addition chain (`z^(2^255-21)`) for X25519/Ed25519 final inversion. Default `1` at `L >= 4` (`SAFEGCD=1`), `L >= 6` (`SAFEGCD=2`), or whenever shared with Weierstrass. |
| `uECC_SUPPORTS_x25519` | `0`, `1` | **Opt-in** (`0` by default) RFC 7748 X25519 ECDH (`uECC_x25519()`, `uECC_x25519_public_key()`, `uECC_x25519_make_key()`). Can be built standalone with all Weierstrass curves set to `0`; adds `+0 B` when disabled. |
| `uECC_SUPPORTS_ed25519` | `0`, `1` | **Opt-in** (`0` by default) RFC 8032 Ed25519 signatures (plus RFC 7748 §4.1 Ed25519→X25519 key conversion when `uECC_SUPPORTS_x25519=1`). Shares `F_{2^255-19}` kernels and `uECC_X25519_COMB` tables with X25519; adds `+0 B` when disabled. |
| `uECC_ED25519_BUILTIN_SHA512` | `0`, `1` | Built-in constant-time FIPS 180-4 SHA-512 for Ed25519 (default `1`). Set `0` to supply external `uECC_sha512_init`/`update`/`final` hooks (with configurable `uECC_SHA512_CTX_SIZE`, default `216`). |
| `uECC_SHA_COMPACT` | `0`, `1`, `2`, `3` | Compactness mode for built-in SHA-256 and SHA-512: `0` = fast native (`64-bit`, `32-bit L3+`, `PIC24/MSP430(CT=0 or SHA-256-only) L4+`, `PIC18 SHA-512 L4+`); `1` = 8-bit compact (`AVR` all levels: SHA-256 `-1.0 KB` & `21%` faster, SHA-512 `-11.0 KB` & `27%` faster; `PIC18` SHA-256-only all levels & `L0–L3`); `2` = 16-bit compact with branchless MSP430 `add/addc` asm (`MSP430` `L0–L3` or `CT=1`+SHA-512; `PIC24` `L0–L3`); `3` = 32-bit compact (32-bit-split out-of-line 64-bit rotates + `v[8]` for SHA-512, `v[8]` for SHA-256; `32-bit` `L0–L2`). |
| `uECC_SUPPORT_ED25519_CONTEXT` | `0`, `1` | **Opt-in** (`0` by default) RFC 8032 `Ed25519ctx` and prehashed `Ed25519ph` (`uECC_ed25519ctx_sign/verify`, `uECC_ed25519ph_sign/verify`; `+276–1,076 B`). |
| `uECC_ED25519_VERIFY_WB` | `2`, `4`, `5`, `6` | Precomputed odd-multiple ROM table width for `B` in Ed25519 on-the-fly wMOF verification: `2` = `{B}` (`96 B`, `L0–L2`), `4` = `{1..7}B` (`384 B`, `L3–L4`, `+0 B` RAM), `5` = `{1..15}B` (`768 B`, `L5`), `6` = `{1..31}B` (`1,536 B`, `L6`). |
| `uECC_ED25519_VERIFY_WA` | `2`, `3`, `4` | On-stack odd-multiple cached table width for `-A` in Ed25519 verification: `2` = `{-A}` (`128 B` RAM, `L0–L3`), `3` = `{-A, -3A}` (`256 B`, `L4–L5`), `4` = `{-A..-7A}` (`512 B`, `L6`). |
| `uECC_SUPPORTS_ECDSA` | `0`, `1` | Compiles in ECDSA signing, verification, and ECDSA curve tables (default `1`). Set `0` for ECDH-only builds to strip ECDSA code and `verify_G`/`n_inv` ROM (`-2.3` to `-9.0 KB` without `--gc-sections`, and `-0.8` to `-2.4 KB` extra at L6 even with `--gc-sections`). |
| `uECC_SUPPORTS_SHA256` | `0`, `1` | **Opt-in** (`0` by default) compact constant-time SHA-256 `uECC_HashContext` adapter (`uECC_SHA256_HashContext_init()`) and raw-message ECDSA helpers (`uECC_sign_sha256()`, `uECC_verify_sha256()`, plus recoverable/recovery variants; governed by `uECC_SHA_COMPACT`; `+1.04–2.67 KB` at `L2`). |
| `uECC_SUPPORTS_SHA512` | `0`, `1` | **Opt-in** (`0` by default) constant-time SHA-512 `uECC_HashContext` adapter (`uECC_SHA512_HashContext_init()`) and raw-message ECDSA helpers (`uECC_sign_sha512()`, `uECC_verify_sha512()`, plus recoverable/recovery variants; governed by `uECC_SHA_COMPACT`; `+1.76–3.41 KB` standalone at `L2`, `+228–542 B` on embedded targets when sharing built-in SHA-512 with Ed25519). |

### 2C. Compile-Time Diagnostics

All compilers emit `#error` for invalid, contradictory, or unsupported settings:
- **Out-of-range / missing settings:** `uECC_PLATFORM` outside `0..14`, `uECC_WORD_SIZE` not in `{1,2,4,8}`, `uECC_OPTIMIZATION_LEVEL` outside `0..6`, zero curves enabled (`uECC_NUM_CURVES == 0`), `uECC_RNG_MAX_TRIES <= 0`, `uECC_ASM_MMOD` outside `0..2`, `uECC_SAFEGCD` outside `0..2`, `uECC_FIXED_BASE_COMB` outside `0..3`, `uECC_COMB_TEETH` not in `{4,5}`, `uECC_COMB_SELECT_FAST` outside `0..2`, `uECC_MULT_WINDOW` not in `{0,3,4}`, `uECC_VERIFY_METHOD` outside `0..3`, `uECC_VERIFY_G_WINDOW` outside `4..8`, `uECC_VERIFY_Q_WINDOW` outside `3..5`, `uECC_MODN_MULT` outside `0..2`, `uECC_X25519_COMB` outside `0..6`, `uECC_ED25519_VERIFY_WB` not in `{2,4,5,6}`, `uECC_ED25519_VERIFY_WA` outside `2..4`, `uECC_SHA_COMPACT` outside `0..3`, `uECC_SHA512_CTX_SIZE <= 0` with external SHA-512, and `uECC_MSP430_HWMULT` not in `{0,16,32}` on MSP430.
- **Constant-time violations (`uECC_CONSTANT_TIME=1`):** `uECC_OPTIMIZATION_LEVEL=0`, `uECC_MMOD_COMPACT=1`, `uECC_MODN_GENERIC=1` (with `uECC_HAS_ECDSA`), `uECC_SAFEGCD=0` (with `uECC_HAS_WEIERSTRASS`), and `uECC_SHA_COMPACT=0` or `3` with built-in SHA-512 (Ed25519 or `uECC_SUPPORTS_SHA512=1`) on MSP430.
- **Incompatible / platform-unsupported combinations:** `uECC_SUPPORTS_ECDSA=0` with `uECC_SUPPORT_RECOVER_PUBKEY=1` or `uECC_SUPPORT_NORMALIZE_SIGNATURE=1`, `uECC_MODN_GENERIC=0` at `L0`, `uECC_SAFEGCD=1` on AVR/PIC18, `uECC_X25519_USE_SAFEGCD=1` with `uECC_SAFEGCD=0`, `uECC_SAFEGCD_VT=1` with `uECC_SAFEGCD != 0` on standalone X25519, `uECC_SECP256K1_GLV_ECDH=1` with `uECC_MULT_WINDOW=0`, `uECC_VLI_NATIVE_LITTLE_ENDIAN=1` on big-endian targets, `uECC_X25519_ARM_FUSED=1` without ARM/Thumb-2 GNU asm and `uECC_ASM_MULT_UNROLL=1` at `L >= 1`, `uECC_X64_ASM=1` / `uECC_X25519_X64_ASM=1` without x86-64 `WORD_SIZE=8` GNU asm at `L >= 1`, `uECC_X64_USE_ADX=1` / `uECC_X25519_X64_ADX=1` without `uECC_X64_ASM=1` / `uECC_X25519_X64_ASM=1` and `-mbmi2 -madx`, `uECC_PIC24_DSP=1` without PIC24 + `__HAS_DSP__` at `L >= 1`, `uECC_DSPIC33A_DSP=1` without dsPIC33A at `L >= 1`, `uECC_ARM_USE_UMAAL=1` on non-UMAAL ARM cores (Thumb-1, ARMv5, Cortex-M3), and PIC18 256-byte RAM bank overflows (`uECC_MULT_WINDOW=4` or `uECC_VERIFY_METHOD=2` with 384-bit curves, or `uECC_VERIFY_METHOD=3` with `uECC_VERIFY_Q_WINDOW=5` / `>= 4` on 384-bit curves).

Non-MSVC builds additionally emit `#warning` for empirically verified **strictly-lossy** combinations (worse or no better in code size, RAM usage, and speed):
- **Modular inversion:** `uECC_SAFEGCD=2` on 32/64-bit non-Thumb-1 targets; `uECC_SAFEGCD=1` on Thumb-1/MSP430/PIC24; `uECC_SAFEGCD=2` with `CT=0 && !uECC_SAFEGCD_VT` on Weierstrass Thumb-1/MSP430/PIC18.
- **Weierstrass field & mod-n arithmetic:** `uECC_P256_MONTGOMERY=1` without `uECC_ASM_MMOD` on AVR/MSP430/PIC18/PIC24; `uECC_P256_MONTGOMERY=0` for standalone `secp256r1` on non-UMAAL ARM/Thumb-2 (`L >= 2`), dsPIC33A, and x86-64 (`uECC_X64_ASM=1`); `uECC_ARM_P256_FUSED=0` for standalone `secp256r1` on non-UMAAL ARM/Thumb-2; `uECC_X64_ASM=0` for standalone `secp256r1` on x86-64 at `L >= 1`; `uECC_SQUARE_FUNC=1` on ARM UMAAL `secp160r1`-only builds; `uECC_MODN_MULT=1` in single-curve non-PIC18 builds.
- **Comb & Curve25519/Ed25519 tables and kernels:** Weierstrass `t5T1` (`uECC_FIXED_BASE_COMB=1, uECC_COMB_TEETH=5`) on non-AVR targets; `uECC_X25519_COMB=4` (`t5T2`) on ARM32/Thumb-2, AVR, MSP430 HWMULT, PIC18, PIC24, and MIPS; `uECC_X25519_COMB=6` (`t5T4`) on ARM UMAAL, AVR, PIC18, and PIC24; `uECC_X25519_FUSED_MUL=0` for standalone Curve25519 on ARM/Thumb-2 (`uECC_ASM_MULT_UNROLL=1`); `uECC_X25519_ASM_FE=0` for standalone X25519 on PIC18 at `L >= 1`; `uECC_SHA_COMPACT=0` or `3` on AVR (or PIC18 SHA-256-only), `1` on 32/64-bit targets (and 16-bit with SHA-512), `2` on AVR/PIC18 with SHA-512, 64-bit targets, and 32-bit SHA-256-only, and `3` on 64-bit or MSP430 (`CT=0`, SHA-512-only) with SHA-512; and `uECC_ED25519_VERIFY_WB=2` with `uECC_ED25519_VERIFY_WA>=3` on AVR, PIC18, dsPIC33A, MIPS, and x86-64.

---

## 3. Per-Architecture Feature Matrix (`L1`–`L6`)

Incremental additions at each level (`1c` = single-curve build, `mc` = multi-curve build; at `L6`, `uECC_ONLY_SECP256K1` additionally enables `uECC_SECP256K1_GLV=1` with `wG=4` and `uECC_SECP256K1_GLV_ECDH=1`):

| Target | L1 | L2 *(default)* | L3 | L4 | L5 | L6 *(max)* |
| --- | --- | --- | --- | --- | --- | --- |
| **ARM Cortex-M4** *(UMAAL)* | Compact L1 asm (unrolled `add/sub` if 1 word size) | `ASM_MMOD=1`, `MULT_UNROLL`, `MODADDSUB`, `P256_MONT` (+ `ADDSUB_UNROLL` if multi-size; + fused P-256 / K-256 if `1c`) | `t4T1` (8pt), `SEL=2+MLA` (**mc:** + `P256_FUSED_MC5`, `MODN=2`) | `SQ=1` *(0 if `p160`-only)*, `t4T2` (16pt), `GCD=1+VT` | **1c:** `t4T4` (32pt), `VM=3` (G4,Q4), `NFI=1`<br>**mc:** `K256_FUSED`, `VM=3` (G4,Q4), `NFI=1` | **1c:** `MODN=2`, `t5T4` (64pt), `MW=4` *(0 if `p160`)*, `wG=5`<br>**mc:** `t4T4` (32pt), `MW=4`, `wG=5` |
| **ARM Cortex-M3** *(non-UMAAL)* | Compact L1 asm (unrolled `add/sub` if 1 word size) | `ASM_MMOD=1`, `MULT_UNROLL`, `MODADDSUB`, `P256_MONT` (+ `ADDSUB_UNROLL` if multi-size; + fused P-256 if `1c`) | `t4T1` (8pt), `SEL=2+MLA` | `SQ=1`, `t4T2` (16pt), `GCD=1+VT` | **1c:** `t5T2` (32pt), `VM=3` (G4,Q4), `NFI=1`<br>**mc:** `MW=3`, `VM=3` (G4,Q4), `NFI=1` | **1c:** `t5T4` (64pt), `MW=4` *(0 if `p160`)*, `wG=5`<br>**mc:** `t5T2` (32pt), `MW=4`, `wG=5` |
| **ARM Cortex-M0+** *(Thumb-1)* | Compact L1 looped asm (unrolled `add/sub` if 1 word size) | `ASM_MMOD=1`, `P256_MONT`, `MODN=2`, `SQ=1` (looped) (+ `ADDSUB_UNROLL` if multi-size) | `t4T1` (8pt), `SEL=1` | **1c:** `MULT_UNROLL`, `t4T2` (16pt)<br>**mc:** `MULT_UNROLL` | **1c:** `t5T2` (32pt), `SEL=2`, `GCD=2+VT`, `VM=3` (G4,Q4), `NFI=1`<br>**mc:** `t4T2` (16pt), `SEL=2`, `GCD=2+VT`, `VM=3` (G4,Q4), `NFI=1` | **1c:** `t5T4` (64pt), `MW=4`, `wG=5`<br>**mc:** `t5T2` (32pt), `MW=4`, `wG=5` |
| **AVR** *(ATmega2560)* | Looped asm, `MODN=2` | `ASM_MMOD=1`, `P256_MONT`, `SQ=1` (looped) | `t4T1` (8pt) | **1c:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `t4T2` (16pt)<br>**mc:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0` | **1c:** `SQ=1`, `t5T2` (32pt), `VM=3` (G4,Q4), `NFI=1`<br>**mc:** `t5T2` (32pt), `GCD=2+VT`, `VM=3` (G4,Q4), `NFI=1` | **1c:** `MODADDSUB`, `AVR_UNROLL_MISC`, `t5T4` (64pt), `GCD=2+VT`, `MW=4`, `wG=5`<br>**mc:** `MODADDSUB`, `AVR_UNROLL_MISC`, `SQ=1`, `MW=4`, `wG=5` |
| **MSP430** *(MPY32/16)* | Looped asm, `MODN=2` | `ASM_MMOD=1`, `ADDSUB_UNROLL`, `MODADDSUB`, `P256_MONT`, `msp_isZero` | `t4T1` (8pt), `SEL=2` | **1c:** `MULT_UNROLL`, `t4T2` (16pt), `VM=1`, `NFI=1`<br>**mc:** `t4T2` (16pt), `VM=1`, `NFI=1` | **1c:** `SQ=1`, `t4T4` (32pt), `VM=3` (G4,Q4)<br>**mc:** `MULT_UNROLL` | **1c:** `t5T4` (64pt), `GCD=2+VT`, `MW=4`, `wG=5`, `msp_set`<br>**mc:** `SQ=1`, `t5T2` (32pt), `GCD=2+VT`, `MW=4`, `VM=3` (G5,Q4), `msp_set` |
| **MSP430** *(SW mult)* | Looped asm | `ASM_MMOD=1`, `SQ=1` (looped) | `t4T1` (8pt), `SEL=2` | **1c:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `MODN=2`, `t4T2` (16pt), `VM=1`<br>**mc:** `t4T2` (16pt), `VM=1`, `NFI=1` | **1c:** `MODADDSUB`, `P256_MONT`, `SQ=1`, `t5T2` (32pt), `VM=3` (G4,Q4), `msp_isZero`<br>**mc:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `MODN=2`, `msp_isZero` | **1c:** `t5T4` (64pt), `MW=4`, `wG=5`, `NFI=1`<br>**mc:** `MODADDSUB`, `P256_MONT`, `SQ=1`, `t5T2` (32pt), `MW=4`, `VM=3` (**G4**,Q4) |
| **PIC18** *(XC8)* | Looped asm, `MODN=2`, `p18_cmp`, `p18_set` | `ASM_MMOD=1`, `P256_MONT`, `SQ=1` (looped), `p18_isZero` | `t4T1` (8pt) | **1c:** `ASM_MMOD=2`, `MULT_UNROLL`, `SQ=0`, `t4T2` (16pt)<br>**mc:** `t4T2` (16pt), `VM=1` | **1c:** `SQ=1`, `t5T2` (32pt), `VM=3` (G4,Q4), `NFI=1`, `p18_clear`<br>**mc:** `ASM_MMOD=2`, `MULT_UNROLL`, `SQ=0` | **1c:** `t5T4` (64pt), `MW=4`, `wG=5`<br>**mc:** `SQ=1`, `t5T2` (32pt), `MW=4`, `VM=3` (G5,Q4), `NFI=1`, `p18_clear` |
| **16-bit PIC** *(PIC24/dsPIC)* | Looped asm | `ASM_MMOD=1`, `P256_MONT`, `SQ=1` (looped) | `t4T1` (8pt), `SEL=1` | **1c:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `MODN=2`, `t4T2` (16pt)<br>**mc:** `t4T2` (16pt), `VM=1` | **1c:** `SQ=1`, `t4T4` (32pt), `GCD=2+VT`, `VM=3` (G4,Q4)<br>**mc:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `MODN=2` | **1c:** `t5T4` (64pt), `SEL=2`, `MW=4`, `wG=5`, `NFI=1`<br>**mc:** `SQ=1`, `t5T2` (32pt), `SEL=2`, `GCD=2+VT`, `MW=4`, `VM=3` (G5,Q4), `NFI=1` |
| **dsPIC33A** *(XC-DSC)* | Looped asm, `ASM_MMOD=1`, `P256_MONT` | `MULT_UNROLL`, `MODADDSUB` *(CT=1)*, `MODN=2` | `t4T1` (8pt), `SEL=2` | `t4T2` (16pt), `GCD=1+VT` | **1c:** `SQ=1`, `t4T4` (32pt), `VM=3` (G4,Q4)<br>**mc:** `t5T2` (32pt), `VM=3` (G4,Q4) | **1c:** `t5T4` (64pt), `MW=4`, `wG=5`, `NFI=1`<br>**mc:** `SQ=1`, `MW=4`, `wG=5`, `NFI=1` |
| **MIPS32** *(PIC32, XC32)* | Looped asm, `ASM_MMOD=1` | `MULT_UNROLL`, `P256_MONT` (**1c:** + `MODN=2`) | `t4T1` (8pt), `SEL=1`, `GCD=1` | `MODADDSUB`, `t4T2` (16pt), `GCD_VT=1` (**1c:** + `SQ=1`) | **1c:** `t4T4` (32pt), `SEL=2`, `VM=3` (G4,Q4)<br>**mc:** `MODN=2`, `t5T2` (32pt), `SEL=2`, `VM=3` (G4,Q4) | **1c:** `t5T4` (64pt), `MW=4`, `wG=5`<br>**mc:** `SQ=1`, `MW=4`, `wG=5`, `NFI=1` |
| **RISC-V** *(RV32IM(C))* | Looped asm, `ASM_MMOD=1` | `MULT_UNROLL`, `P256_MONT` (**1c:** + `P256_FUSED`, `MODN=2`) | `t4T1` (8pt), `SEL=2` (**mc:** + `P256_FUSED_MC`) | `SQ=1`, `t4T2` (16pt), `GCD=1+VT` | **1c:** `t4T4` (32pt), `VM=3` (G4,Q4), `NFI=1`<br>**mc:** `MODN=2`, `t5T2` (32pt), `VM=3` (G4,Q4), `NFI=1` | **1c:** `t5T4` (64pt), `MW=4`, `wG=5`<br>**mc:** `MW=4`, `wG=5` |
| **RISC-V** *(RV64IM(C))* | Looped asm, `ASM_MMOD=1`, `P256_MONT` | `MULT_UNROLL` (**1c:** + `P256_FUSED` / `K256_FUSED`, `MODN=2`) | `t4T1` (8pt), `SEL=2` (**mc:** + `P256_FUSED_MC`, `K256_FUSED`) | `SQ=1`, `t4T2` (16pt), `GCD=1+VT` | **1c:** `t4T4` (32pt), `VM=3` (G4,Q4), `NFI=1`<br>**mc:** `MODN=2`, `t5T2` (32pt), `VM=3` (G4,Q4), `NFI=1` | **1c:** `t5T4` (64pt), `MW=4`, `wG=5`<br>**mc:** `MW=4`, `wG=5` |
| **x86-64 / Generic C** | Fast reductions, `P256_MONT`, `MODN=2` (+ `X64_ASM` on x86-64, auto `BMI2+ADX`) | `SQ=1`, `GCD=1` *(if `WORD_SIZE>=4`)* | `t4T1` (8pt), `SEL=1` | `t4T2` (16pt), `GCD_VT=1`, `VM=1` | `t5T2` (32pt), `MW=3`, `VM=3` (G4,Q4), `NFI=1` | `MW=4`, `wG=5` (**1c:** + `t5T4` 64pt) |

---

## 4. High-RAM Trade-Offs, `secp256k1` GLV & MSP430 48 KB Headroom

### 4A. Why `uECC_VERIFY_METHOD=2` (`wNAF4`) Stays Opt-In

`uECC_VERIFY_METHOD=2` requires **0 ROM tables** (`+620..+1,606 B` code) for `+22.7%..+30.3%` faster verification, making it high-ROI by Flash alone (`rA = 0.55–1.04`). However, storing both `{1,3,5,7}G` and `{1,3,5,7}Q` plus digit buffers in RAM raises `uECC_verify()` stack by **`+576..+816 B`** over `VM=0` — **`+432..+545 B` more than `uECC_VERIFY_METHOD=3` (`wQ=4`)** and **`+80..+208 B` above `uECC_MULT_WINDOW=4`'s ECDH stack** on 9 of the 10 original embedded targets (`arm_m4`, `arm_m3`, `arm_m0`, `avr`, `msp430_mpy32`, `msp430_sw`, `pic24`, `dspic33a`, `mips`). Keeping `VM=2` opt-in lets `L1 -> L6` climb smoothly in RAM; enable `-DuECC_VERIFY_METHOD=2` explicitly when multi-curve ROM is tighter than RAM.

### 4B. `secp256k1` GLV Measured Impact (Single-Curve `L6`)

Measured delta on `secp256k1`-only **L6** (`uECC_MULT_WINDOW=4`, `uECC_VERIFY_METHOD=3`, `uECC_VERIFY_G_WINDOW=4`) adding both `uECC_SECP256K1_GLV=1` and `uECC_SECP256K1_GLV_ECDH=1` (now enabled automatically at `L6` when `uECC_ONLY_SECP256K1`):

| Target | L6 without GLV (Code / RAM) | L6 with GLV (Code / RAM) | ΔCode | ΔRAM | ECDH Speedup | Verify Speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ARM Cortex-M4 | 14,368 B / 1,276 B | 15,512 B / 1,324 B | `+1,144 B` (`+8.0%`) | `+48 B` | **+36.1%** | **+37.0%** |
| ARM Cortex-M3 | 15,068 B / 1,344 B | 16,236 B / 1,392 B | `+1,168 B` (`+7.8%`) | `+48 B` | **+37.6%** | **+37.0%** |
| ARM Cortex-M0+ | 14,460 B / 1,400 B | 15,556 B / 1,440 B | `+1,096 B` (`+7.6%`) | `+40 B` | **+39.8%** | **+38.2%** |
| AVR (ATmega2560) | 31,436 B / 1,494 B | 34,558 B / 1,523 B | `+3,122 B` (`+9.9%`) | `+29 B` | **+39.8%** | **+38.2%** |
| MSP430 (MPY32) | 20,322 B / 1,238 B | 22,000 B / 1,278 B | `+1,678 B` (`+8.3%`) | `+40 B` | **+39.6%** | **+38.6%** |
| MSP430 (SW mult) | 20,136 B / 1,327 B | 21,792 B / 1,368 B | `+1,656 B` (`+8.2%`) | `+41 B` | **+42.2%** | **+39.5%** |
| PIC18 (XC8) | 37,038 B / 2,147 B | 40,288 B / 2,209 B | `+3,250 B` (`+8.8%`) | `+62 B` | **+37.5%** | **+37.3%** |
| 16-bit PIC (PIC24/dsPIC) | 30,630 B / 1,586 B | 33,009 B / 1,614 B | `+2,379 B` (`+7.8%`) | `+28 B` | **+39.2%** | **+38.0%** |
| dsPIC33A (XC-DSC) | 25,640 B / 1,780 B | 29,312 B / 1,808 B | `+3,672 B` (`+14.3%`) | `+28 B` | **+41.7%** | **+40.0%** |
| MIPS32 (PIC32, XC32) | 31,972 B / 1,504 B | 35,088 B / 1,560 B | `+3,116 B` (`+9.7%`) | `+56 B` | **+41.9%** | **+39.6%** |
| RISC-V (RV32IMAC) | 17,758 B / 1,280 B | 19,310 B / 1,344 B | `+1,552 B` (`+8.7%`) | `+64 B` | **+42.7%** | **+41.0%** |
| RISC-V (RV64IMAC) | 17,278 B / 1,304 B | 18,764 B / 1,384 B | `+1,486 B` (`+8.6%`) | `+80 B` | **+40.9%** | **+39.3%** |

*Why GLV is opt-in in multi-curve builds:* Both the generic and GLV code paths remain linked (`+1.4..+3.9 KB` for `GLV_ECDH` alone) with zero benefit to the other four curves. Also note `GLV + VM=3 (wG=4)` adds **`-4..+1 B`** peak RAM over `MW=4` (`+71 B` on PIC18 compiled stack), compared to `+258..+324 B` for `GLV + VM=2` and `+317..+424 B` for `GLV + VM=1`.

### 4C. MSP430F5529 48 KB (`49,152 B`) Small-Model ROM Verification (`mc5` L6)

 * **MSP430 MPY32 `mc5` L6:** `42,036 B` (`CT=0`, `+7,116 B` headroom) / **`42,604 B`** (`CT=1`, `+6,548 B` headroom), peak RAM `1,276 B` (`CT=0`) / `1,274 B` (`CT=1`).
 * **MSP430 SW mult `mc5` L6:** `44,472 B` (`CT=0`, `+4,680 B` headroom) / **`46,526 B`** (`CT=1`, `+2,626 B` headroom), peak RAM `1,366 B`. (`msp430_sw mc5 L6` stays at `uECC_VERIFY_G_WINDOW=4` because `wG=5` overflows 48 KB when `CT=1`.)

---

## 5. Per-Architecture Measured Benchmarks (`L0`–`L6`)

All measurements below were captured directly from `test/bench.py` with `uECC_CONSTANT_TIME=0` (code = `.text` + `.rodata` or XC program memory; RAM = static `.data`/`.bss` + peak stack high-water mark across ECDH `E`, KeyGen `KG`, Sign `S`, and Verify `V`). Speedup (`vs. L1`) is the geometric mean across all four operations.

### ARM Cortex-M4

*Thumb-2 with `UMAAL` (`arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Os`, QEMU `mps2-an386` icount).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 5,424 B | — | 884 B | 296.67M | 296.65M | 297.15M | 346.43M | 0.02x |
| **L1** | 5,792 B | — | 784 B | 5.19M | 5.19M | 5.48M | 6.26M | **1.00x** |
| **L2** *(default)* | 6,548 B | `+13.1%` | 752 B | 808K | 806K | 867K | 1.05M | **6.28x** |
| **L3** | 7,980 B | `+21.9%` | 728 B | 808K | 328K | 386K | 1.05M | **9.63x** |
| **L4** | 9,744 B | `+22.1%` | 792 B | 733K | 230K | 256K | 900K | **12.43x** |
| **L5** | 11,516 B | `+18.2%` | 976 B | 732K | 205K | 231K | 697K | **13.98x** |
| **L6** | 14,996 B | `+30.2%` | 1,312 B | 624K | 186K | 205K | 675K | **15.49x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 8,288 B | — | 948 B | 429.51M | 429.51M | 430.15M | 501.52M | 0.02x |
| **L1** | 9,380 B | — | 824 B | 7.06M | 7.05M | 7.64M | 8.64M | **1.00x** |
| **L2** *(default)* | 12,216 B | `+30.2%` | 824 B | 953K | 951K | 1.02M | 1.26M | **7.29x** |
| **L3** | 16,120 B | `+32.0%` | 816 B | 892K | 365K | 427K | 1.18M | **11.89x** |
| **L4** | 20,424 B | `+26.7%` | 840 B | 805K | 253K | 274K | 1000K | **15.59x** |
| **L5** | 23,160 B | `+13.4%` | 1,056 B | 789K | 249K | 270K | 758K | **16.92x** |
| **L6** | 29,316 B | `+26.6%` | 1,376 B | 675K | 219K | 241K | 736K | **18.83x** |

 * Single-word-size builds enable unrolled `add`/`sub`/`rshift1` at **L1**; multi-size builds enable them at **L2**.
 * Single-curve `secp256r1` uses fused Montgomery `mult`/`square` from **L2**; multi-curve builds enable `uECC_ARM_P256_FUSED_MULTICURVE=1` (`+468 B`) and `uECC_MODN_MULT=2` (`+0 B`, since `uECC_vli_mult` is already linked) at **L3**.
 * `secp160r1`-only builds keep `uECC_SQUARE_FUNC=0` (strictly lossy on 5x5 UMAAL — emits `#warning` if forced) and `uECC_MULT_WINDOW=0` at all levels.
 * `uECC_ARM_SECP256K1_FUSED=1` (`L2+` single-curve `secp256k1`, `L5+` multi-curve) fuses `UMAAL` multiplication/squaring with inline Crandall reduction, cutting `secp256k1` runtime by `10–13%` and peak RAM by `68–76 B` (single-curve `L6` with GLV reaches `399.4K` ECDH / `176.9K` KeyGen / `197.6K` Sign / `441.0K` Verify).

### ARM Cortex-M3

*Thumb-2 without `UMAAL` (`arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -Os`, QEMU `mps2-an385` icount).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 5,420 B | — | 884 B | 296.67M | 296.65M | 297.15M | 346.43M | 0.02x |
| **L1** | 5,792 B | — | 784 B | 5.19M | 5.19M | 5.48M | 6.26M | **1.00x** |
| **L2** *(default)* | 7,208 B | `+24.4%` | 748 B | 1.43M | 1.43M | 1.49M | 1.77M | **3.62x** |
| **L3** | 8,648 B | `+20.0%` | 724 B | 1.43M | 534K | 593K | 1.77M | **5.83x** |
| **L4** | 10,712 B | `+23.9%` | 792 B | 1.27M | 372K | 398K | 1.52M | **7.54x** |
| **L5** | 12,712 B | `+18.7%` | 972 B | 1.27M | 322K | 347K | 1.16M | **8.65x** |
| **L6** | 15,596 B | `+22.7%` | 1,308 B | 1.03M | 287K | 312K | 1.13M | **9.71x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 8,284 B | — | 948 B | 429.51M | 429.51M | 430.15M | 501.52M | 0.02x |
| **L1** | 9,380 B | — | 824 B | 7.06M | 7.05M | 7.64M | 8.64M | **1.00x** |
| **L2** *(default)* | 13,184 B | `+40.6%` | 824 B | 1.53M | 1.53M | 1.60M | 1.93M | **4.61x** |
| **L3** | 16,620 B | `+26.1%` | 856 B | 1.53M | 579K | 648K | 1.93M | **7.37x** |
| **L4** | 20,956 B | `+26.1%` | 864 B | 1.37M | 403K | 432K | 1.66M | **9.55x** |
| **L5** | 23,176 B | `+10.6%` | 1,096 B | 1.18M | 400K | 429K | 1.27M | **10.65x** |
| **L6** | 29,100 B | `+25.6%` | 1,416 B | 1.12M | 344K | 373K | 1.23M | **11.68x** |

 * Without `UMAAL`, `uECC_MODN_MULT` stays `0` at all levels (`+888 B` for `+0.5%` average gain).
 * Multi-curve builds step through `uECC_MULT_WINDOW=3` at **L5** before `4` at **L6**; `secp160r1`-only builds keep `uECC_MULT_WINDOW=0`.

### ARM Cortex-M0+

*Thumb-1 (`arm-none-eabi-gcc -mcpu=cortex-m0plus -mthumb -Os`, QEMU `mps2-an385` icount).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 5,512 B | — | 880 B | 383.63M | 383.61M | 384.22M | 447.98M | 0.02x |
| **L1** | 5,900 B | — | 776 B | 9.38M | 9.38M | 9.84M | 11.32M | **1.00x** |
| **L2** *(default)* | 6,344 B | `+7.5%` | 756 B | 7.04M | 7.04M | 7.15M | 8.11M | **1.36x** |
| **L3** | 7,684 B | `+21.1%` | 788 B | 7.04M | 2.37M | 2.48M | 8.11M | **2.32x** |
| **L4** | 9,524 B | `+23.9%` | 872 B | 4.50M | 1.29M | 1.38M | 5.29M | **3.90x** |
| **L5** | 12,072 B | `+26.8%` | 1,144 B | 4.47M | 1.06M | 1.14M | 3.95M | **4.62x** |
| **L6** | 14,868 B | `+23.2%` | 1,408 B | 3.47M | 940K | 1.02M | 3.83M | **5.26x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 8,456 B | — | 936 B | 522.07M | 522.05M | 522.86M | 609.59M | 0.02x |
| **L1** | 9,556 B | — | 812 B | 11.60M | 11.60M | 12.33M | 14.17M | **1.00x** |
| **L2** *(default)* | 11,688 B | `+22.3%` | 788 B | 7.13M | 7.13M | 7.25M | 8.26M | **1.67x** |
| **L3** | 15,068 B | `+28.9%` | 868 B | 7.13M | 2.42M | 2.54M | 8.26M | **2.84x** |
| **L4** | 19,964 B | `+32.5%` | 964 B | 4.65M | 1.65M | 1.75M | 5.51M | **4.22x** |
| **L5** | 24,520 B | `+22.8%` | 1,204 B | 4.62M | 1.31M | 1.39M | 4.11M | **5.11x** |
| **L6** | 30,768 B | `+25.5%` | 1,484 B | 3.61M | 1.10M | 1.18M | 3.98M | **5.95x** |

 * Requires `-fomit-frame-pointer` (enabled at `-O1`+).
 * Row-loop `uECC_SQUARE_FUNC=1` at **L2** is size-generic (`+208 B` even across all 5 curves). Karatsuba unrolled `mult` + `square` activate at **L4**.
 * At **L5**, `uECC_SAFEGCD=2` is paired with `uECC_SAFEGCD_VT=1` (using `SAFEGCD=2` without `SAFEGCD_VT` at `CT=0` is slower and emits `#warning`).

### AVR (ATmega2560)

*`avr-gcc -mmcu=atmega2560 -Os`, cycle-accurate AVR simulator.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 11,136 B | — | 986 B | 2847.62M | 2847.53M | 2851.97M | 3324.82M | 0.03x |
| **L1** | 11,342 B | — | 914 B | 72.41M | 72.43M | 73.35M | 86.00M | **1.00x** |
| **L2** *(default)* | 14,458 B | `+27.5%` | 959 B | 52.86M | 52.86M | 53.79M | 61.80M | **1.37x** |
| **L3** | 16,748 B | `+15.8%` | 1,048 B | 52.85M | 17.94M | 18.87M | 61.80M | **2.34x** |
| **L4** | 19,200 B | `+14.6%` | 996 B | 24.59M | 7.03M | 7.77M | 30.12M | **5.35x** |
| **L5** | 23,988 B | `+24.9%` | 1,140 B | 22.31M | 5.49M | 6.22M | 20.24M | **6.81x** |
| **L6** | 31,268 B | `+30.3%` | 1,499 B | 16.98M | 4.55M | 4.92M | 18.68M | **8.26x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 16,228 B | — | 1,674 B | 3483.64M | 3483.56M | 3488.61M | 4067.47M | 0.02x |
| **L1** | 17,655 B | — | 1,690 B | 76.37M | 76.38M | 77.32M | 90.65M | **1.00x** |
| **L2** *(default)* | 22,453 B | `+27.2%` | 1,580 B | 52.96M | 52.96M | 53.90M | 61.85M | **1.45x** |
| **L3** | 26,829 B | `+19.5%` | 1,648 B | 52.95M | 18.01M | 18.95M | 61.85M | **2.46x** |
| **L4** | 38,763 B | `+44.5%` | 1,723 B | 24.69M | 8.85M | 9.57M | 30.14M | **5.05x** |
| **L5** | 50,163 B | `+29.4%` | 1,867 B | 24.35M | 5.70M | 6.09M | 22.48M | **6.81x** |
| **L6** | 63,853 B | `+27.3%` | 2,213 B | 17.21M | 5.17M | 5.56M | 18.82M | **8.14x** |

 * Requires `-O1` or higher. `uECC_SAFEGCD=1` is unsupported (`#error`); `uECC_P256_MONTGOMERY=1` without `uECC_ASM_MMOD` emits `#warning`.
 * `uECC_SQUARE_FUNC` is `1` at **L2–L3** (compact `+198 B` looped square), `0` at **L4** (when Karatsuba `mult` + unrolled `add`/`sub` enter), and `1` again at **L5** (`1c`) / **L6** (`mc`).

### MSP430 (MPY32)

*`msp430-elf-gcc -mmcu=msp430f5529 -Os` (`uECC_MSP430_HWMULT=32`, small model).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 7,218 B | — | 774 B | 2326.48M | 2326.43M | 2329.81M | 2716.86M | 0.01x |
| **L1** | 7,432 B | — | 664 B | 27.49M | 27.48M | 27.87M | 32.44M | **1.00x** |
| **L2** *(default)* | 8,504 B | `+14.4%` | 636 B | 11.25M | 11.25M | 11.52M | 13.45M | **2.43x** |
| **L3** | 10,198 B | `+19.9%` | 636 B | 11.26M | 3.98M | 4.24M | 13.45M | **4.04x** |
| **L4** | 13,268 B | `+30.1%` | 854 B | 9.45M | 2.72M | 2.98M | 9.36M | **5.55x** |
| **L5** | 16,482 B | `+24.2%` | 892 B | 8.93M | 2.29M | 2.54M | 8.12M | **6.34x** |
| **L6** | 20,932 B | `+27.0%` | 1,240 B | 7.11M | 1.94M | 2.15M | 7.79M | **7.38x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 10,896 B | — | 792 B | 2456.76M | 2456.71M | 2460.27M | 2868.91M | 0.01x |
| **L1** | 12,440 B | — | 698 B | 31.56M | 31.55M | 31.95M | 37.21M | **1.00x** |
| **L2** *(default)* | 14,882 B | `+19.6%` | 656 B | 11.55M | 11.54M | 11.83M | 13.81M | **2.72x** |
| **L3** | 18,460 B | `+24.0%` | 670 B | 11.55M | 4.07M | 4.36M | 13.81M | **4.52x** |
| **L4** | 21,188 B | `+14.8%` | 884 B | 11.55M | 3.28M | 3.56M | 11.40M | **5.27x** |
| **L5** | 27,408 B | `+29.4%` | 888 B | 9.79M | 2.81M | 3.09M | 9.69M | **6.16x** |
| **L6** | 42,036 B | `+53.4%` | 1,276 B | 7.41M | 2.24M | 2.46M | 8.03M | **7.75x** |

 * Devices with 16-bit `MPY16` (`uECC_MSP430_HWMULT=16`) share the same `L0`–`L6` ladder.
 * Multi-curve builds defer unrolled MPY `mult` from **L4** to **L5** (with `uECC_SQUARE_FUNC=0`, cutting the jump to `+29.4%`), then enable unrolled `square` at **L6** (`42,036 B` `CT=0` / `42,604 B` `CT=1`, fitting inside 48 KB small-model ROM).

### MSP430 (SW mult)

*`msp430-elf-gcc -mmcu=msp430f5529 -mhwmult=none -DuECC_MSP430_HWMULT=0 -Os`.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 7,234 B | — | 774 B | 2724.63M | 2724.63M | 2728.29M | 3181.87M | 0.04x |
| **L1** | 7,884 B | — | 664 B | 107.31M | 107.31M | 108.01M | 126.14M | **1.00x** |
| **L2** *(default)* | 8,728 B | `+10.7%` | 636 B | 78.38M | 78.38M | 79.08M | 88.39M | **1.38x** |
| **L3** | 10,538 B | `+20.7%` | 662 B | 78.38M | 25.16M | 25.86M | 88.40M | **2.43x** |
| **L4** | 12,784 B | `+21.3%` | 976 B | 53.18M | 14.35M | 14.82M | 52.22M | **4.04x** |
| **L5** | 16,982 B | `+32.8%` | 982 B | 47.94M | 10.42M | 10.89M | 41.94M | **5.12x** |
| **L6** | 19,974 B | `+17.6%` | 1,330 B | 36.15M | 9.13M | 9.61M | 40.35M | **5.92x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 10,920 B | — | 792 B | 2860.79M | 2861.02M | 2864.81M | 3341.22M | 0.04x |
| **L1** | 12,718 B | — | 696 B | 111.32M | 111.33M | 112.05M | 130.84M | **1.00x** |
| **L2** *(default)* | 15,202 B | `+19.5%` | 650 B | 78.49M | 78.50M | 79.22M | 88.55M | **1.43x** |
| **L3** | 18,948 B | `+24.6%` | 698 B | 78.49M | 25.19M | 25.92M | 88.55M | **2.52x** |
| **L4** | 21,652 B | `+14.3%` | 886 B | 78.49M | 20.36M | 21.09M | 72.05M | **2.94x** |
| **L5** | 29,586 B | `+36.6%` | 1,012 B | 53.49M | 14.43M | 14.92M | 52.26M | **4.17x** |
| **L6** | 44,472 B | `+50.3%` | 1,366 B | 36.52M | 10.50M | 10.99M | 42.00M | **5.66x** |

 * `uECC_P256_MONTGOMERY` is deferred until **L5** (`1c`) / **L6** (`mc`) because software multiplication dominates over Solinas vs. Montgomery reduction.
 * Multi-curve **L6** uses `uECC_VERIFY_G_WINDOW=4` so `uECC_CONSTANT_TIME=1` stays within MSP430F5529's 48 KB small-model ROM (`46,526 B`).

### PIC18 (XC8)

*Microchip XC8 v3.10 (`-mcpu=PIC18F57Q84 -O2`), program bytes & compiled-stack RAM.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 14,560 B | — | 1,442 B | 9789.57M | 9789.13M | 9803.79M | 11429.44M | 0.01x |
| **L1** | 15,938 B | — | 1,282 B | 88.35M | 88.35M | 89.01M | 104.40M | **1.00x** |
| **L2** *(default)* | 16,854 B | `+5.7%` | 1,409 B | 41.99M | 41.99M | 42.64M | 48.70M | **2.11x** |
| **L3** | 19,808 B | `+17.5%` | 1,511 B | 41.99M | 14.17M | 14.81M | 48.70M | **3.61x** |
| **L4** | 25,638 B | `+29.4%` | 1,712 B | 27.33M | 7.81M | 8.36M | 32.79M | **5.93x** |
| **L5** | 32,762 B | `+27.8%` | 1,758 B | 24.19M | 5.76M | 6.32M | 21.46M | **7.87x** |
| **L6** | 36,526 B | `+11.5%` | 2,147 B | 19.26M | 5.16M | 5.73M | 20.75M | **8.85x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 18,034 B | — | 1,453 B | 9789.61M | 9789.17M | 9803.83M | 11429.49M | 0.01x |
| **L1** | 22,190 B | — | 1,443 B | 88.48M | 88.48M | 89.14M | 104.55M | **1.00x** |
| **L2** *(default)* | 24,420 B | `+10.0%` | 1,422 B | 42.12M | 42.12M | 42.77M | 48.85M | **2.11x** |
| **L3** | 29,366 B | `+20.3%` | 1,528 B | 42.12M | 14.21M | 14.85M | 48.85M | **3.60x** |
| **L4** | 32,938 B | `+12.2%` | 1,655 B | 42.12M | 11.46M | 12.11M | 40.53M | **4.19x** |
| **L5** | 50,078 B | `+52.0%` | 1,854 B | 27.51M | 7.86M | 8.41M | 27.81M | **6.16x** |
| **L6** | 69,370 B | `+38.5%` | 2,154 B | 19.41M | 5.83M | 6.39M | 20.92M | **8.33x** |

 * XC8 overlays non-overlapping compiled-stack frames statically. `p18_cmp` + `p18_set` (`+38..+40 B`) are enabled at **L1**; `p18_isZero` at **L2**; `p18_clear` at **L5** (`1c`) / **L6** (`mc`).
 * Multi-curve builds defer Karatsuba `kmult` (`uECC_ASM_MULT_UNROLL=1` and `uECC_ASM_MMOD=2`) from **L4** to **L5**.

### 16-bit PIC (PIC24/dsPIC)

*Microchip XC16 v2.10 (`-mcpu=24FJ1024GB610 -O2`), 24-bit instruction-byte units.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 10,689 B | — | 1,176 B | 567.46M | 567.43M | 568.37M | 662.62M | 0.03x |
| **L1** | 11,106 B | — | 1,056 B | 16.25M | 16.25M | 16.42M | 19.29M | **1.00x** |
| **L2** *(default)* | 11,787 B | `+6.1%` | 1,028 B | 9.41M | 9.42M | 9.59M | 11.20M | **1.72x** |
| **L3** | 13,905 B | `+18.0%` | 1,020 B | 9.41M | 3.29M | 3.46M | 11.20M | **2.89x** |
| **L4** | 19,587 B | `+40.9%` | 1,086 B | 6.42M | 1.84M | 1.99M | 7.77M | **4.62x** |
| **L5** | 26,037 B | `+32.9%` | 1,246 B | 5.73M | 1.44M | 1.54M | 5.14M | **5.98x** |
| **L6** | 31,764 B | `+22.0%` | 1,586 B | 4.44M | 1.26M | 1.36M | 4.91M | **6.89x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 16,767 B | — | 1,198 B | 751.66M | 751.63M | 752.79M | 877.68M | 0.02x |
| **L1** | 18,486 B | — | 1,080 B | 16.51M | 16.52M | 16.70M | 19.61M | **1.00x** |
| **L2** *(default)* | 20,679 B | `+11.9%` | 1,060 B | 9.46M | 9.47M | 9.65M | 11.27M | **1.74x** |
| **L3** | 26,025 B | `+25.9%` | 1,062 B | 9.46M | 3.33M | 3.52M | 11.27M | **2.91x** |
| **L4** | 30,024 B | `+15.4%` | 1,252 B | 9.46M | 2.67M | 2.86M | 9.47M | **3.38x** |
| **L5** | 42,747 B | `+42.4%` | 1,254 B | 6.51M | 1.89M | 2.05M | 6.67M | **4.80x** |
| **L6** | 63,633 B | `+48.9%` | 1,622 B | 4.53M | 1.42M | 1.52M | 4.96M | **6.55x** |

 * Program memory is in XC16's 24-bit instruction-byte units (multiply by `2/3` for 16-bit instruction-word count). Multi-curve builds defer unrolled `mult`/`add`/`sub`/`modAdd`/`modSub` from **L4** to **L5**.
 * On dsPIC30F/33F/33E/33C parts (`__HAS_DSP__`), opt-in `-DuECC_PIC24_DSP=1` delivers `-38%..-56%` execution time and `-99..-4,281 B` smaller code on dsPIC33CK (non-reentrant, `64–68 B` static X/Y RAM for up to 256-bit curves, `96–100 B` with 384-bit curves).

### dsPIC33A (XC-DSC)

*Microchip XC-DSC v4.00 (`-mcpu=33AK128MC106 -O2`), 32-bit DSC core.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 15,024 B | — | 1,360 B | 304.58M | 304.57M | 305.06M | 355.64M | 0.01x |
| **L1** | 14,944 B | — | 1,256 B | 3.30M | 3.29M | 3.38M | 3.97M | **1.00x** |
| **L2** *(default)* | 15,896 B | `+6.4%` | 1,180 B | 2.09M | 2.09M | 2.17M | 2.55M | **1.57x** |
| **L3** | 18,348 B | `+15.4%` | 1,156 B | 2.09M | 763K | 845K | 2.55M | **2.55x** |
| **L4** | 20,512 B | `+11.8%` | 1,292 B | 2.04M | 569K | 601K | 2.40M | **3.05x** |
| **L5** | 22,900 B | `+11.6%` | 1,456 B | 1.97M | 484K | 518K | 1.80M | **3.58x** |
| **L6** | 26,348 B | `+15.1%` | 1,784 B | 1.57M | 418K | 450K | 1.73M | **4.11x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 22,276 B | — | 1,436 B | 434.25M | 434.24M | 434.90M | 507.04M | 0.01x |
| **L1** | 25,660 B | — | 1,228 B | 3.33M | 3.33M | 3.43M | 4.02M | **1.00x** |
| **L2** *(default)* | 28,316 B | `+10.4%` | 1,228 B | 2.15M | 2.15M | 2.25M | 2.65M | **1.53x** |
| **L3** | 33,596 B | `+18.6%` | 1,220 B | 2.15M | 795K | 887K | 2.65M | **2.48x** |
| **L4** | 37,360 B | `+11.2%` | 1,340 B | 2.09M | 588K | 621K | 2.47M | **3.00x** |
| **L5** | 44,076 B | `+18.0%` | 1,528 B | 2.09M | 502K | 536K | 1.94M | **3.44x** |
| **L6** | 49,200 B | `+11.6%` | 1,856 B | 1.64M | 488K | 521K | 1.78M | **3.79x** |

 * `uECC_ASM_MMOD=1` and `uECC_P256_MONTGOMERY=1` are active from **L1** (`+8 B` single-curve for `+16%` speed). Unrolled CT `modAdd`/`modSub` activates automatically at `L >= 2` when `uECC_CONSTANT_TIME=1`.
 * Opt-in `-DuECC_DSPIC33A_DSP=1` uses `MAC.L` (`-28%..-37%` time and `-596..-984 B` smaller in simulation); confirm on target silicon before production use.

### MIPS32 (PIC32, XC32)

*Microchip XC32 v5.10 (`-mprocessor=32MX795F512L -O2`), QEMU `4KEc` instructions.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | *sim timeout* | — | — | — | — | — | — | — |
| **L1** | 18,104 B | — | 888 B | 4.89M | 4.88M | 5.04M | 5.79M | **1.00x** |
| **L2** *(default)* | 19,312 B | `+6.7%` | 872 B | 2.78M | 2.78M | 2.93M | 3.33M | **1.74x** |
| **L3** | 22,308 B | `+15.5%` | 916 B | 2.68M | 892K | 937K | 3.01M | **3.19x** |
| **L4** | 25,532 B | `+14.5%` | 916 B | 2.32M | 633K | 663K | 2.65M | **4.05x** |
| **L5** | 28,060 B | `+9.9%` | 1,216 B | 2.32M | 550K | 582K | 2.07M | **4.61x** |
| **L6** | 32,656 B | `+16.4%` | 1,512 B | 1.82M | 472K | 502K | 2.01M | **5.32x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | *sim timeout* | — | — | — | — | — | — | — |
| **L1** | 22,888 B | — | 896 B | 4.97M | 4.96M | 5.12M | 5.89M | **1.00x** |
| **L2** *(default)* | 27,552 B | `+20.4%` | 864 B | 2.94M | 2.93M | 3.09M | 3.51M | **1.68x** |
| **L3** | 32,916 B | `+19.5%` | 912 B | 2.83M | 928K | 979K | 3.20M | **3.08x** |
| **L4** | 39,128 B | `+18.9%` | 920 B | 2.56M | 683K | 719K | 2.94M | **3.77x** |
| **L5** | 47,624 B | `+21.7%` | 1,232 B | 2.51M | 562K | 594K | 2.23M | **4.47x** |
| **L6** | 53,780 B | `+12.9%` | 1,704 B | 1.87M | 548K | 579K | 2.07M | **4.96x** |

 * Constant-time `uECC_ASM_MMOD=1` is active from **L1**; scheduled constant-time assembly `uECC_SAFEGCD=1` enters at **L3** (`+VT` at **L4**). microMIPS (PIC32MM) code is ~25–30% smaller.
 * `uECC_VERIFY_NO_FINAL_INV` stays `0` on single-curve MIPS (`rA = 6.73`), enabled at **L6** in multi-curve builds.

### RISC-V (RV32IMAC)

*`riscv64-unknown-elf-gcc -march=rv32imac -mabi=ilp32 -Os`, QEMU `qemu-riscv32` instructions.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | *sim timeout* | — | — | — | — | — | — | — |
| **L1** | 8,966 B | — | 740 B | 5.79M | 5.78M | 5.93M | 6.89M | **1.00x** |
| **L2** *(default)* | 10,212 B | `+13.9%` | 720 B | 3.66M | 3.66M | 3.80M | 4.39M | **1.57x** |
| **L3** | 11,774 B | `+15.3%` | 720 B | 3.66M | 1.30M | 1.45M | 4.39M | **2.59x** |
| **L4** | 14,564 B | `+23.7%` | 872 B | 3.48M | 934K | 975K | 3.99M | **3.23x** |
| **L5** | 16,452 B | `+13.0%` | 984 B | 3.46M | 811K | 855K | 3.07M | **3.69x** |
| **L6** | 19,416 B | `+18.0%` | 1,296 B | 2.70M | 693K | 735K | 2.98M | **4.27x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | *sim timeout* | — | — | — | — | — | — | — |
| **L1** | 14,306 B | — | 800 B | 5.90M | 5.90M | 6.06M | 7.05M | **1.00x** |
| **L2** *(default)* | 15,776 B | `+10.3%` | 832 B | 3.91M | 3.91M | 4.07M | 4.72M | **1.50x** |
| **L3** | 20,314 B | `+28.8%` | 768 B | 3.73M | 1.34M | 1.50M | 4.51M | **2.58x** |
| **L4** | 25,452 B | `+25.3%` | 936 B | 3.54M | 951K | 997K | 4.08M | **3.23x** |
| **L5** | 31,812 B | `+25.0%` | 1,056 B | 3.54M | 809K | 853K | 3.14M | **3.73x** |
| **L6** | 33,636 B | `+5.7%` | 1,344 B | 2.77M | 806K | 850K | 3.05M | **4.00x** |

 * Requires the M extension (`__riscv_mul`) and 32 registers (RV32E and M-less RV32I cores fall back to portable C); does not require `-fomit-frame-pointer`.
 * Zero-stack CIOS fused `secp256r1` Montgomery multiply (`uECC_RV32_P256_FUSED=1`) activates at **L2** (`1c`) / **L3** (`mc`), cutting `secp256r1` runtime by `~6%` and peak RAM by `76–80 B` at `L2`–`L3`. Register-resident Crandall reduction for `secp256k1` (`L1+`) delivers `1.62M / 655K / 697K / 1.87M` at single-curve `L6` (with GLV).

### RISC-V (RV64IMAC)

*`riscv64-unknown-elf-gcc -march=rv64imac -mabi=lp64 -Os`, QEMU `qemu-riscv64` instructions.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | *sim timeout* | — | — | — | — | — | — | — |
| **L1** | 9,004 B | — | 920 B | 2.01M | 2.01M | 2.10M | 2.42M | **1.00x** |
| **L2** *(default)* | 9,992 B | `+11.0%` | 872 B | 1.49M | 1.49M | 1.57M | 1.81M | **1.34x** |
| **L3** | 11,624 B | `+16.3%` | 792 B | 1.49M | 544K | 630K | 1.81M | **2.17x** |
| **L4** | 13,938 B | `+19.9%` | 968 B | 1.40M | 383K | 413K | 1.61M | **2.76x** |
| **L5** | 15,844 B | `+13.7%` | 1,096 B | 1.39M | 333K | 365K | 1.24M | **3.15x** |
| **L6** | 18,870 B | `+19.1%` | 1,320 B | 1.09M | 291K | 321K | 1.21M | **3.60x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | *sim timeout* | — | — | — | — | — | — | — |
| **L1** | 13,908 B | — | 1,032 B | 2.08M | 2.08M | 2.18M | 2.52M | **1.00x** |
| **L2** *(default)* | 14,642 B | `+5.3%` | 1,032 B | 1.68M | 1.68M | 1.77M | 2.05M | **1.23x** |
| **L3** | 20,120 B | `+37.4%` | 968 B | 1.55M | 575K | 670K | 1.91M | **2.13x** |
| **L4** | 25,634 B | `+27.4%` | 1,160 B | 1.46M | 400K | 432K | 1.67M | **2.74x** |
| **L5** | 32,418 B | `+26.5%` | 1,192 B | 1.46M | 346K | 378K | 1.30M | **3.13x** |
| **L6** | 34,494 B | `+6.4%` | 1,448 B | 1.15M | 344K | 376K | 1.26M | **3.35x** |

 * Uses 64-bit limbs (`uECC_WORD_SIZE=8`) with `mul`/`mulhu` (`__riscv_mul`; M-less RV64I falls back to portable C) and does not require `-fomit-frame-pointer`.
 * Constant-time `uECC_P256_MONTGOMERY=1` is active from **L1**; zero-stack fused `secp256r1` Montgomery multiply/square (`uECC_RV64_P256_FUSED=1`) activates at **L2** (`1c`) / **L3** (`mc`). Fused 64-bit Crandall `secp256k1` kernels deliver `575K / 242K / 274K / 668K` at single-curve `L6` (with GLV).

### x86-64 (`uECC_X64_ASM=1`)

*`gcc -O2` on x86-64 Linux (`uECC_WORD_SIZE=8`, baseline `mulq`/`addq`/`adcq` assembly; min wall time in us).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (us) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 17,706 B | — | 1,248 B | 14883.1 us | 14607.8 us | 14570.9 us | 16955.8 us | 0.01x |
| **L1** | 19,028 B | — | 1,120 B | 87.0 us | 86.1 us | 94.4 us | 100.7 us | **1.00x** |
| **L2** *(default)* | 20,463 B | `+7.5%` | 1,340 B | 77.6 us | 77.7 us | 81.0 us | 94.6 us | **1.11x** |
| **L3** | 22,927 B | `+12.0%` | 1,252 B | 77.6 us | 27.6 us | 30.9 us | 94.4 us | **1.84x** |
| **L4** | 24,801 B | `+8.2%` | 1,368 B | 78.0 us | 21.7 us | 24.2 us | 78.6 us | **2.17x** |
| **L5** | 27,230 B | `+9.8%` | 1,468 B | 64.5 us | 18.8 us | 21.4 us | 68.5 us | **2.51x** |
| **L6** | 29,886 B | `+9.8%` | 1,740 B | 61.2 us | 16.8 us | 19.3 us | 66.5 us | **2.71x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (us) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 25,762 B | — | 1,376 B | 15102.9 us | 15137.9 us | 15217.4 us | 17800.6 us | 0.01x |
| **L1** | 27,450 B | — | 2,024 B | 94.5 us | 94.7 us | 103.4 us | 113.5 us | **1.00x** |
| **L2** *(default)* | 31,050 B | `+13.1%` | 2,180 B | 86.1 us | 86.0 us | 90.3 us | 103.7 us | **1.11x** |
| **L3** | 35,906 B | `+15.6%` | 2,204 B | 86.0 us | 28.7 us | 32.2 us | 103.8 us | **1.89x** |
| **L4** | 39,446 B | `+9.9%` | 2,220 B | 85.4 us | 22.5 us | 25.2 us | 85.3 us | **2.25x** |
| **L5** | 48,353 B | `+22.6%` | 2,468 B | 68.1 us | 19.4 us | 22.0 us | 75.6 us | **2.63x** |
| **L6** | 49,713 B | `+2.8%` | 2,712 B | 65.7 us | 19.4 us | 22.1 us | 73.2 us | **2.67x** |

 * `uECC_X64_ASM=1` (active at `L >= 1`) is `1.9x–3.7x` faster than portable C (`uECC_X64_ASM=0`) while reducing stack usage (`-60` to `-440 B`) and shrinking code on `secp256k1`, `secp384r1`, and `brainpoolP384r1` (`-1.2` to `-2.9 KB`).
 * Compiling with `-mbmi2 -madx` (or `-march=native` on Intel Broadwell+ / AMD Zen+) automatically enables `mulx`/`adcx`/`adox` paths for an additional `8–29%` speedup: at `L6`, `secp256r1` reaches `56.4 / 15.5 / 17.9 / 62.6 us` (`2.5x` vs. C), `secp256k1` `36.1 / 14.6 / 17.1 / 41.4 us` (`2.9x`), `secp384r1` `162.2 / 43.6 / 47.5 / 182.5 us` (`4.1x`), `brainpoolP256r1` `87.6 / 20.3 / 22.8 / 94.7 us` (`2.4x`), and `brainpoolP384r1` `246.2 / 57.6 / 61.9 / 270.9 us` (`2.6x`).
 * Non-x86-64 generic C platforms (`uECC_arm64`, `uECC_x86`, M-less/RV32E `uECC_riscv32`, M-less `uECC_riscv64`, `uECC_arch_other`) share the same level ladder without `uECC_X64_ASM` (`uECC_SAFEGCD=1` requires `uECC_WORD_SIZE >= 4`). Even on host platforms, `uECC_VERIFY_METHOD=2` (`wNAF4`) is kept opt-in; **L5–L6** use `uECC_VERIFY_METHOD=3` (`wMOF`).

---

## 6. Opt-In X25519 Benchmarks (`L0`–`L6`)

Measured with `uECC_SUPPORTS_x25519=1` and all Weierstrass curves disabled (`uECC_CONSTANT_TIME=0`, RFC 7748 §6.1 vectors). Levels `L1`–`L6` were originally placed from a 12-target marginal Pareto sweep:

* **L0–L2:** Zero lookup tables. `L2` enables core assembly, `uECC_X25519_PTR_SWAP=1` on cacheless MCUs (never enabled by default on cached CPUs), `uECC_X25519_FUSED_MUL=1` on standalone ARM32/Thumb-2 and RISC-V, and `uECC_X25519_ASM_HELPERS=1` where high-ROI (`L1` PIC18; `L2` PIC24/dsPIC33A/MIPS/RISC-V/MSP430-MPY32).
* **L3:** Adds the 8-point Ed25519 signed Niels fixed-base comb (`uECC_X25519_COMB=1`, `768 B` table) for `~2x` faster key generation (+ `ASM_HELPERS` on ARM/AVR/MSP430-MPY16, `PTR_SWAP` on PIC18).
* **L4:** Expands to 16-point comb (`COMB=2`, `1.5 KB`), unrolled multiplication, `SAFEGCD=1` on 32/64-bit targets, and `FUSED_MUL` on Thumb-1, AVR, and standalone MSP430-MPY32.
* **L5:** Expands to 32-point `t4T4` comb (`COMB=3`, `3.0 KB`, 8-way scan — strictly beats 16-way `t5T2` on 10/12 targets), `CLAMP_TAIL=1`, `ASM_ADDSUB=1` (ARM32/Thumb-2, AVR, PIC), and `ASM_HELPERS` on MSP430-SW.
* **L6:** Expands to 64-point comb (`COMB=5` `t4T8` or `COMB=6` `t5T4`, `6.0 KB`, standalone only; multi-curve caps at `COMB=3`), `SAFEGCD=2` on 8/16-bit and Thumb-1 targets (faster than Fermat even with `uECC_CONSTANT_TIME=1`), and `ASM_ADDSUB` on MSP430/MIPS32/RISC-V.

X25519 always uses constant-time Fermat (`L0`–`L3` / `L0`–`L5`) or constant-time SafeGCD (`L4`–`L6` / `L6`) inversion — `uECC_SAFEGCD_VT` is never used on unblinded X25519 `Z` — and achieves verified 0-cycle / 0-instruction spread across all 12 embedded/RISC-V simulators (`L1`–`L6`) with `uECC_CONSTANT_TIME=1` (as well as `uECC_CONSTANT_TIME=0` except ARM L1 where `CT=1` uses branchless primitives).

| Architecture | Unit | L0 | L1 | L2 *(default)* | L3 | L4 | L5 | L6 *(max)* | Peak RAM (L2 -> L6) |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **ARM Cortex-M4** | icount | 1,664 B<br>3.91M / 3.60M | 1,668 B<br>3.08M / 2.84M | 1,936 B<br>**439K** / 416K | 4,092 B<br>438K / **232K** | 6,264 B<br>**385K** / **169K** | 8,096 B<br>**375K** / **150K** | 11,168 B<br>**375K** / **142K** | 620 -> 812 B |
| **ARM Cortex-M3** | icount | 1,680 B<br>3.91M / 3.60M | 1,688 B<br>3.08M / 2.84M | 2,580 B<br>**858K** / 795K | 4,736 B<br>857K / **421K** | 7,268 B<br>**692K** / **270K** | 9,100 B<br>**678K** / **238K** | 12,404 B<br>**678K** / **218K** | 628 -> 812 B |
| **ARM Cortex-M0+** | icount | 1,712 B<br>15.1M / 13.8M | 1,676 B<br>7.10M / 6.57M | 1,828 B<br>**4.91M** / 4.50M | 3,856 B<br>4.70M / **2.25M** | 6,108 B<br>**2.89M** / **1.16M** | 7,772 B<br>**2.86M** / **1.03M** | 11,704 B<br>**2.69M** / **750K** | 668 -> 1,028 B |
| **AVR (ATmega2560)** | cycles | 2,948 B<br>102.1M / 92.8M | 2,724 B<br>42.6M / 39.0M | 2,756 B<br>**35.9M** / 32.5M | 6,482 B<br>34.2M / **16.4M** | 11,050 B<br>**15.1M** / **6.11M** | 15,788 B<br>**12.7M** / **4.89M** | 21,652 B<br>**12.0M** / **3.82M** | 576 -> 836 B |
| **MSP430 (MPY32)** | cycles | 2,374 B<br>44.0M / 40.1M | 2,266 B<br>10.3M / 9.68M | 2,860 B<br>**7.20M** / 6.58M | 5,012 B<br>7.20M / **3.49M** | 7,554 B<br>**5.30M** / **2.17M** | 11,018 B<br>**4.72M** / **1.81M** | 15,928 B<br>**4.49M** / **1.47M** | 574 -> 742 B |
| **MSP430 (MPY16)** | cycles | 2,374 B<br>44.0M / 40.1M | 2,224 B<br>15.8M / 14.6M | 2,330 B<br>**13.8M** / 12.9M | 4,932 B<br>13.2M / **6.21M** | 9,030 B<br>**9.28M** / **3.62M** | 13,226 B<br>**8.04M** / **2.93M** | 18,330 B<br>**7.52M** / **2.14M** | 576 -> 742 B |
| **MSP430 (SW mult)** | cycles | 2,444 B<br>330.2M / 296.2M | 2,542 B<br>68.7M / 62.4M | 2,872 B<br>**54.6M** / 48.3M | 4,914 B<br>54.6M / **25.6M** | 7,392 B<br>**41.0M** / **15.1M** | 11,372 B<br>**35.5M** / **12.0M** | 16,882 B<br>**33.5M** / **8.54M** | 582 -> 762 B |
| **PIC18 (XC8)** | cycles | 5,754 B<br>347.7M / 315.0M | 4,932 B<br>32.4M / 29.3M | 5,414 B<br>**28.1M** / 25.0M | 9,184 B<br>28.0M / **13.9M** | 14,724 B<br>**18.8M** / **7.92M** | 20,702 B<br>**15.5M** / **6.30M** | 27,642 B<br>**14.8M** / **5.22M** | 797 -> 1,134 B |
| **16-bit PIC (PIC24)** | cycles | 3,894 B<br>16.8M / 15.4M | 3,786 B<br>7.25M / 6.70M | 3,816 B<br>**6.13M** / 5.54M | 6,651 B<br>6.13M / **2.92M** | 11,472 B<br>**4.28M** / **1.69M** | 16,317 B<br>**3.60M** / **1.34M** | 22,413 B<br>**3.37M** / **1.04M** | 718 -> 1,010 B |
| **dsPIC33A (XC-DSC)** | cycles | 5,616 B<br>5.70M / 5.23M | 5,348 B<br>2.41M / 2.25M | 6,052 B<br>**1.37M** / 1.26M | 8,568 B<br>1.37M / **675K** | 11,372 B<br>**1.26M** / **450K** | 13,980 B<br>**1.19M** / **386K** | 17,008 B<br>**1.19M** / **357K** | 788 -> 980 B |
| **MIPS32 (PIC32)** | insns | 3,360 B<br>5.38M / 4.93M | 3,536 B<br>2.99M / 2.77M | 5,188 B<br>**1.49M** / 1.38M | 8,008 B<br>1.49M / **721K** | 11,948 B<br>**1.31M** / **475K** | 13,680 B<br>**1.30M** / **416K** | 17,596 B<br>**1.29M** / **378K** | 688 -> 820 B |
| **RISC-V (RV32IMAC)** | insns | 2,196 B<br>5.10M / 4.68M | 2,558 B<br>3.16M / 2.93M | 3,276 B<br>**1.90M** / 1.76M | 5,450 B<br>1.90M / **906K** | 9,002 B<br>**1.69M** / **589K** | 10,718 B<br>**1.68M** / **512K** | 14,282 B<br>**1.67M** / **471K** | 628 -> 856 B |
| **RISC-V (RV64IMAC)** | insns | 2,266 B<br>1.70M / 1.58M | 2,170 B<br>951K / 882K | 2,512 B<br>**599K** / 563K | 4,680 B<br>598K / **299K** | 7,012 B<br>**550K** / **221K** | 8,726 B<br>**545K** / **197K** | 11,986 B<br>**544K** / **184K** | 680 -> 936 B |
| **x86-64 (`gcc -O2`)** | us | 3,984 B<br>122.1 / 114.0 | 3,880 B<br>46.4 / 41.6 | 4,280 B<br>**43.8** / 38.7 | 7,326 B<br>43.3 / **21.0** | 10,262 B<br>**40.1** / **14.3** | 12,126 B<br>**39.9** / **12.6** | 15,198 B<br>**39.9** / **11.8** | 712 -> 1,052 B |
| **x86-64 (`-mbmi2 -madx`)** | us | 3,984 B<br>118.6 / 114.3 | 3,864 B<br>40.8 / 36.8 | 4,248 B<br>**37.1** / 33.0 | 7,342 B<br>36.9 / **17.4** | 10,262 B<br>**34.8** / **12.5** | 12,126 B<br>**35.0** / **11.1** | 15,214 B<br>**34.9** / **10.5** | 704 -> 1,052 B |

*Each cell shows standalone code size (`uECC.o` `.text` + `.rodata`, or full-image program space on PIC18/PIC24/dsPIC33A) and `ECDH / KeyGen` time.*

When X25519 is added alongside existing Weierstrass curves (`secp256r1` or all 5 default curves) at `L2`, it shares the 256-bit multiplier/squarer and SafeGCD routines, adding only **+1.36 KB** (Cortex-M0+), **+1.56–2.02 KB** (Cortex-M4), **+2.49 KB** (AVR), **+2.66 KB** (MSP430 MPY32), **+3.56 KB** (MIPS), or **+3.43–3.48 KB** (x86-64), and **+0 B** when disabled (`uECC_SUPPORTS_x25519=0`).

---

## 7. Opt-In Ed25519 Benchmarks (`L0`–`L6`)

Measured with `uECC_SUPPORTS_ed25519=1` (built-in constant-time SHA-512, all other curves disabled, `uECC_CONSTANT_TIME=0`, 32-byte message). Ed25519 shares the `F_{2^255-19}` assembly kernels, SafeGCD inversion, and signed Niels fixed-base comb (`uECC_X25519_COMB`) directly with X25519, and uses a zero-buffer on-the-fly wMOF double scalar multiplication for signature verification (`uECC_ED25519_VERIFY_WB` / `uECC_ED25519_VERIFY_WA`):

* **L0–L2:** Zero comb tables (`uECC_X25519_COMB=0`), minimal single-point verify (`wB=2`, `wA=2`), and compact SHA-512 on AVR/PIC18 (`uECC_SHA_COMPACT=1`), MSP430/PIC24 (`2`), and 32-bit targets (`3`).
* **L3:** Adds 8-point `uECC_X25519_COMB=1` (`~3x` faster KeyGen & Sign), `uECC_ED25519_VERIFY_WB=4` (`+288–358 B` ROM, `+0 B` RAM, `-7–10%` Verify), and transitions 32-bit targets from `uECC_SHA_COMPACT=3` to `0`.
* **L4:** Expands to 16-point comb (`COMB=2`), `wA=3` (`{-A, -3A}`, `+128–256 B` RAM), unrolled / fused `F_{2^255-19}` multiplication, `SAFEGCD=1` (32/64-bit), and native 64-bit SHA-512 on PIC18/PIC24/MSP430 (`CT=0`).
* **L5:** Expands to 32-point `t4T4` comb (`COMB=3`), `wB=5` (`{1..15}B`), and fused `ASM_ADDSUB` (ARM32/Thumb-2, AVR, PIC18/PIC24/dsPIC33A; MSP430/MIPS32/RISC-V at `L6`).
* **L6:** Expands to 64-point comb (`COMB=5`/`6`, standalone Curve25519 only), `wB=6` (`{1..31}B`), `wA=4` (`{-A..-7A}`), and `SAFEGCD=2` on 8/16-bit and Thumb-1 targets.

Ed25519 secret-path inversions (`uECC_ed25519_public_key()`, `uECC_ed25519_sign()`, `uECC_ed25519_sign_with_public_key()`) always use constant-time Fermat or constant-time SafeGCD inversion even when `uECC_CONSTANT_TIME=0`. With `uECC_CONSTANT_TIME=1`, they achieve verified **0-cycle / 0-instruction spread** across all 12 embedded/RISC-V simulators (`L1`–`L6`). On MSP430, `uECC_CONSTANT_TIME=1` automatically selects `uECC_SHA_COMPACT=2` (branchless 4-instruction `add/addc` inline assembly); MSP430 software-multiply builds (`uECC_MSP430_HWMULT=0`) also use a branchless 4-bit multiply in Barrett mod-`L` reduction.

| Architecture | Unit | L0 | L1 | L2 *(default)* | L3 | L4 | L5 | L6 *(max)* | Peak RAM (L2 -> L6) |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **ARM Cortex-M4** | icount | 6,176 B<br>6.32M / 6.40M / 5.42M | 6,156 B<br>4.95M / 5.04M / 4.26M | 6,788 B<br>**811K** / 895K / **679K** | 8,620 B<br>**250K** / **293K** / **605K** | 11,180 B<br>**187K** / **231K** / **513K** | 13,248 B<br>**168K** / **212K** / **489K** | 17,120 B<br>**160K** / **202K** / **477K** | 1,236 -> 1,620 B |
| **ARM Cortex-M3** | icount | 6,196 B<br>6.32M / 6.40M / 5.42M | 6,180 B<br>4.95M / 5.04M / 4.26M | 7,432 B<br>**1.48M** / 1.56M / **1.26M** | 9,272 B<br>**439K** / **482K** / **1.15M** | 12,188 B<br>**289K** / **332K** / **898K** | 14,252 B<br>**255K** / **299K** / **859K** | 18,356 B<br>**236K** / **279K** / **838K** | 1,244 -> 1,632 B |
| **ARM Cortex-M0+** | icount | 6,096 B<br>24.0M / 24.1M / 20.9M | 6,036 B<br>11.2M / 11.4M / 9.75M | 6,212 B<br>**8.42M** / 8.55M / **6.98M** | 8,152 B<br>**2.28M** / **2.35M** / **6.25M** | 10,596 B<br>**1.19M** / **1.25M** / **3.59M** | 12,516 B<br>**1.06M** / **1.13M** / **3.46M** | 17,420 B<br>**778K** / **844K** / **3.21M** | 1,276 -> 1,744 B |
| **AVR (ATmega2560)** | cycles | 11,992 B<br>163.6M / 165.7M / 142.4M | 11,762 B<br>68.3M / 70.1M / 59.2M | 11,838 B<br>**61.1M** / 62.9M / **51.3M** | 14,676 B<br>**17.2M** / **19.1M** / **46.1M** | 20,264 B<br>**6.98M** / **8.74M** / **19.6M** | 25,212 B<br>**5.76M** / **7.52M** / **16.3M** | 32,514 B<br>**4.69M** / **6.44M** / **15.1M** | 1,235 -> 1,707 B |
| **MSP430 (MPY32)** | cycles | 8,232 B<br>70.7M / 72.3M / 61.7M | 8,104 B<br>16.8M / 18.2M / 14.5M | 9,100 B<br>**12.4M** / 13.9M / **10.8M** | 10,588 B<br>**4.20M** / **5.63M** / **10.1M** | 16,142 B<br>**2.70M** / **3.88M** / **7.09M** | 19,874 B<br>**2.34M** / **3.52M** / **6.26M** | 25,866 B<br>**2.00M** / **3.18M** / **5.89M** | 1,132 -> 1,546 B |
| **MSP430 (MPY16)** | cycles | 8,232 B<br>70.7M / 72.3M / 61.7M | 8,062 B<br>25.6M / 27.0M / 22.2M | 8,298 B<br>**22.7M** / 24.2M / **19.7M** | 10,352 B<br>**6.92M** / **8.37M** / **17.9M** | 17,344 B<br>**4.16M** / **5.24M** / **11.9M** | 21,808 B<br>**3.46M** / **4.55M** / **10.2M** | 27,994 B<br>**2.68M** / **3.76M** / **9.47M** | 1,134 -> 1,522 B |
| **MSP430 (SW mult)** | cycles | 8,410 B<br>524.4M / 526.8M / 454.5M | 8,342 B<br>109.9M / 111.5M / 96.0M | 8,802 B<br>**96.0M** / 97.6M / **79.4M** | 10,290 B<br>**26.3M** / **27.9M** / **72.8M** | 15,662 B<br>**15.6M** / **16.8M** / **50.5M** | 20,282 B<br>**12.6M** / **13.8M** / **43.1M** | 26,882 B<br>**9.10M** / **10.3M** / **40.3M** | 1,140 -> 1,644 B |
| **PIC18 (XC8)** | cycles | 16,124 B<br>556.5M / 560.7M / 485.0M | 15,942 B<br>53.9M / 57.0M / 46.7M | 16,434 B<br>**49.6M** / 52.7M / **41.6M** | 18,630 B<br>**15.5M** / **18.6M** / **38.4M** | 27,874 B<br>**8.74M** / **10.4M** / **23.9M** | 33,912 B<br>**7.12M** / **8.82M** / **19.5M** | 42,310 B<br>**6.05M** / **7.73M** / **18.3M** | 1,576 -> 2,071 B |
| **16-bit PIC (PIC24)** | cycles | 11,466 B<br>27.0M / 27.4M / 23.5M | 11,328 B<br>11.7M / 12.1M / 10.1M | 11,700 B<br>**10.3M** / 10.7M / **8.84M** | 13,839 B<br>**3.10M** / **3.48M** / **8.20M** | 22,218 B<br>**1.75M** / **1.89M** / **5.32M** | 27,372 B<br>**1.41M** / **1.54M** / **4.39M** | 35,031 B<br>**1.11M** / **1.24M** / **4.07M** | 1,462 -> 1,852 B |
| **dsPIC33A (XC-DSC)** | cycles | 14,012 B<br>9.18M / 9.34M / 7.95M | 13,368 B<br>3.91M / 4.05M / 3.36M | 14,496 B<br>**2.32M** / 2.46M / **2.00M** | 16,900 B<br>**702K** / **756K** / **1.82M** | 20,624 B<br>**477K** / **531K** / **1.62M** | 23,508 B<br>**411K** / **467K** / **1.49M** | 27,356 B<br>**384K** / **437K** / **1.46M** | 1,496 -> 1,900 B |
| **MIPS32 (PIC32)** | insns | 12,940 B<br>8.64M / 8.78M / 7.49M | 12,740 B<br>4.82M / 4.96M / 4.13M | 14,620 B<br>**2.46M** / 2.59M / **2.10M** | 16,428 B<br>**743K** / **789K** / **1.91M** | 21,192 B<br>**497K** / **543K** / **1.61M** | 23,072 B<br>**437K** / **484K** / **1.55M** | 27,792 B<br>**401K** / **446K** / **1.52M** | 1,336 -> 1,720 B |
| **RISC-V (RV32IMAC)** | insns | 8,212 B<br>8.26M / 8.41M / 7.17M | 8,522 B<br>5.13M / 5.28M / 4.41M | 9,484 B<br>**3.15M** / 3.30M / **2.71M** | 11,224 B<br>**928K** / **980K** / **2.48M** | 15,316 B<br>**611K** / **663K** / **2.12M** | 17,236 B<br>**533K** / **585K** / **2.09M** | 21,614 B<br>**493K** / **544K** / **1.96M** | 1,252 -> 1,680 B |
| **RISC-V (RV64IMAC)** | insns | 8,156 B<br>2.77M / 2.80M / 2.38M | 8,444 B<br>1.55M / 1.58M / 1.33M | 8,774 B<br>**995K** / 1.02M / **850K** | 10,262 B<br>**311K** / **338K** / **790K** | 13,154 B<br>**233K** / **261K** / **696K** | 15,074 B<br>**208K** / **236K** / **686K** | 19,138 B<br>**197K** / **223K** / **642K** | 1,336 -> 1,720 B |
| **x86-64 (`gcc -O2`)** | us | 13,766 B<br>199.9 / 201.2 / 171.4 | 14,254 B<br>68.3 / 69.9 / 63.5 | 14,606 B<br>**65.2** / 66.8 / **59.9** | 15,790 B<br>**21.8** / **23.5** / **55.6** | 19,550 B<br>**15.1** / **17.0** / **49.3** | 21,438 B<br>**13.3** / **15.3** / **47.9** | 25,342 B<br>**12.6** / **14.2** / **46.8** | 1,424 -> 1,872 B |
| **x86-64 (`-mbmi2 -madx`)** | us | 13,766 B<br>193.1 / 201.6 / 167.0 | 14,190 B<br>57.1 / 58.8 / 53.3 | 14,606 B<br>**53.7** / 55.4 / **49.1** | 15,782 B<br>**18.1** / **19.7** / **45.5** | 19,550 B<br>**13.2** / **15.0** / **40.9** | 21,470 B<br>**11.7** / **13.6** / **39.6** | 25,374 B<br>**11.1** / **12.7** / **38.8** | 1,424 -> 1,872 B |

*Each cell shows standalone code size (`uECC.o` `.text` + `.rodata`, or full-image program space on PIC18/PIC24/dsPIC33A) and `KeyGen / Sign(pk) / Verify` time on a 32-byte message (`uECC_ed25519_sign()`, which recomputes the public key from the 32-byte seed, takes ~`KeyGen + Sign(pk)`).*

* **Built-in SHA-512 & external hook:** With `uECC_SHA_COMPACT`, built-in SHA-512 accounts for **1.57 KB** at `L0–L2` / **1.78 KB** at `L3+` (Cortex-M4), **1.50 KB** / **1.81 KB** (Cortex-M0+), **2.47 KB** / **3.41 KB** (dsPIC33A), **2.05 KB** (MSP430 `L0–L3`), **2.35 KB** / **2.67 KB** (MIPS), **2.88 KB** (AVR), or **1.93 KB** (x86-64). Setting `-DuECC_ED25519_BUILTIN_SHA512=0` removes it completely so applications can supply external `uECC_sha512_init`/`update`/`final` hooks.
* **Combined X25519 + Ed25519:** Sharing field kernels and comb tables makes a complete Curve25519 suite (`X25519 + Ed25519 + Ed25519→X25519 key conversion`) only **7.61 / 12.0 / 17.9 KB** on Cortex-M4 (`L2`/`L4`/`L6`), **7.03 / 11.5 / 18.3 KB** on Cortex-M0+, **10.6 / 17.3 / 26.9 KB** on MSP430 MPY32, **13.6 / 21.9 / 34.0 KB** on AVR, and **17.1 / 22.0 / 27.9 KB** on x86-64.
* **Optional `Ed25519ctx` / `Ed25519ph` (`uECC_SUPPORT_ED25519_CONTEXT=1`):** Adds only **+276–308 B** (ARM), **+360 B** (MSP430), **+570–576 B** (AVR), **+864 B** (MIPS), or **+1,044–1,076 B** (x86-64). Default builds (`uECC_SUPPORTS_ed25519=0`) have **+0 B** overhead.

