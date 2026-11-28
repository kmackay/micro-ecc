# micro-ecc Optimization Reference

This document covers the internal design of `uECC_OPTIMIZATION_LEVEL` (`0`–`6`, default `2`), every compile-time override macro in [optimization-levels.inc](optimization-levels.inc), high-RAM / opt-in trade-offs, and full measured benchmarks across all 11 supported target families.

For general usage and a quick level overview, see [README.md](README.md).

---

## 1. Level Ladder Overview (`L0`–`L6`)

The `L0`–`L6` ladder was restacked from a global Pareto sweep (`%ΔCode / %Avg4Speed`) across all 10 embedded targets in both single-curve (`secp256r1`) and all-5-curve (`mc5`) builds, subject to three design constraints:

1. **Monotonic size, speed, and RAM tiers:** Code size and overall speed improve strictly at every step `L1 -> L6` on all 11 targets. Peak RAM stays low at `L1`–`L3`, steps to medium at `L4`–`L5`, and reaches high RAM only at `L6` (zero mid-ladder RAM cliffs from `uECC_VERIFY_METHOD=2`).
2. **Curve-aware defaults (`uECC_MULTI_CURVE`, `uECC_ONLY_SECP*`):** Multi-curve builds defer large per-size unrolled multiplication (`L4 -> L5` on MSP430, PIC18, and PIC24), cap the default fixed-base comb at 32 points (64-point `t5T4` is single-curve `L6` only), keep `secp256k1` GLV opt-in, and cap `msp430_sw` `mc5` `L6` at `uECC_VERIFY_G_WINDOW=4` so `uECC_CONSTANT_TIME=1` stays within MSP430F5529's 48 KB small-model ROM.
3. **Even multiplicative step spacing:** Across the 10 embedded targets, geometric-mean Flash growth is ~`19%/step` (`secp256r1`) and ~`26%/step` (all 5 curves), with `uECC_OPTIMIZATION_LEVEL=2` kept as the backwards-compatible zero-table, minimal-RAM default.

| Level | Role | RAM Tier | Typical `secp256r1` Speed vs. L1 |
| :---: | --- | --- | ---: |
| **L0** | Pure C generic bit-by-bit reduction (no assembly) | Low | `0.01x–0.04x` |
| **L1** | Minimal looped assembly + tiny zero-RAM PIC18 helpers (`cmp_unsafe`, `set`) | Lowest | `1.0x` |
| **L2** *(default)* | Fast core assembly (`uECC_ASM_MMOD`), `P256_MONT` (except MSP430 SW), looped squaring, 0 comb tables | Lowest (`<= L1` on 9/10 embedded) | `1.4x–6.2x` |
| **L3** | 8-point signed fixed-base comb (`t4T1`) + fast comb selection (+ Cortex-M4 multi-curve fused P-256 & `MODN_MULT=2`) | Low (`+0..+137 B` vs. L2) | `2.3x–9.4x` |
| **L4** | 16-point comb (`t4T2`), `SAFEGCD=1+VT` (32-bit), unrolled mult (`1c` + Thumb-1/AVR/MIPS `mc`), JSF verify (`VM=1`) on 8/16-bit & generic C | Low -> Medium | `3.1x–12.2x` |
| **L5** | 32-point comb (`t4T4`/`t5T2`), wMOF verify (`VM=3`, `wG=4`, `wQ=4`), no-final-inversion (`asm=3` unrolled mult enters here for `mc` 8/16-bit) | Medium | `3.6x–13.7x` |
| **L6** | `MULT_WINDOW=4`, wMOF `wG=5` (`wG=4` on `msp430_sw mc` and `k256` GLV), unrolled squaring, 64-point comb (`t5T4`, single-curve only), `secp256k1` GLV (`k256`-only) | High | `4.0x–15.2x` |

---

## 2. Compile-Time Macro Reference

Every macro below can be overridden with `-D<macro>=<value>` when compiling `uECC.c`. All defaults live in [optimization-levels.inc](optimization-levels.inc).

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
| `uECC_P256_MONTGOMERY` | `0`, `1` | Constant-time 96-bit block Montgomery reduction (zero multiplies) for `secp256r1`. Public APIs stay in standard representation. Default `1` at `L >= 1` on dsPIC33A/generic C, `L >= 5` (`1c`) / `L >= 6` (`mc`) on MSP430 SW, `L >= 2` elsewhere. |
| `uECC_USE_MONT_REDC` | `0`, `1` | Constant-time generic Montgomery reduction (`uECC_vli_mont_redc`, plus fused CIOS `uECC_vli_mont_mult` on ARM UMAAL 256-bit and 64-bit `__int128`). Auto `1` at `L >= 1` whenever `brainpoolP256r1` or `brainpoolP384r1` is enabled (0 bytes when disabled). |
| `uECC_SQUARE_FUNC` | `0`, `1` | Dedicated squaring routine. On AVR, MSP430 SW, PIC18, and PIC24, looped squaring is enabled at `L2+`, temporarily disabled when unrolled multiplication first enters, and re-enabled (unrolled) one level higher. Kept `0` on ARM UMAAL `secp160r1`-only builds. |
| `uECC_SAFEGCD` | `0`, `1`, `2` | Modular inversion: `0` = binary extended Euclidean (VT), `1` = 30-bit-limb safegcd (32/64-bit; `#error` on AVR/PIC18), `2` = 14-bit-limb safegcd (8/16-bit & Thumb-1). Forced to `1` or `2` when `uECC_CONSTANT_TIME=1` at `L >= 1`. |
| `uECC_SAFEGCD_VT` | `0`, `1` | Variable-time early-exit `divsteps_var` for public-data inversions (Verify, window normalization) and all inversions when `CT=0`. Secret-data inversions remain strictly constant-time when `CT=1`. |
| `uECC_MODINV_PUB_BINARY` | `0`, `1` | Uses binary Euclidean inversion for public data when `uECC_SAFEGCD == 2` (active on MSP430 SW when `uECC_SAFEGCD_VT=1`). |
| `uECC_FIXED_BASE_COMB` | `0`, `1`, `2`, `3` | Signed fixed-base comb for generator `G`: `0` = off, `1` = 1 table, `2` = 2 tables, `3` = 4 tables (`2^(c-1)` tables). |
| `uECC_COMB_TEETH` | `4`, `5` | Teeth per comb table: `4` = 8 pts/table (`512 B` per 256-bit table), `5` = 16 pts/table (`1024 B`). Note: `t4T2` (2x8 = 16 pt) strictly beats `t5T1` (1x16) on all 10 embedded targets. |
| `uECC_COMB_SELECT_FAST` | `0`, `1`, `2` | Constant-time comb table scan: `0` = baseline (compact AVR/PIC18 asm for 4-teeth), `1` = unrolled portable C, `2` = inline assembly scan. |
| `uECC_ARM_SELC_MLA` | `0`, `1` | Thumb-2 (`uECC_COMB_SELECT_FAST=2`): uses `MUL`/`MLA` instead of `AND`/`ORR` (default `L >= 3` on ARM32/Thumb-2). |
| `uECC_MULT_WINDOW` | `0`, `3`, `4` | Constant-time variable-base scalar mult (`uECC_shared_secret()`): `0` = Co-Z Montgomery ladder, `3` = 3-bit signed window (`{3P..7P}`), `4` = 4-bit signed window (`{3P..15P}`). Kept `0` on ARM32/Thumb-2 `secp160r1`-only builds. |
| `uECC_VERIFY_METHOD` | `0`, `1`, `2`, `3` | `uECC_verify()` multi-scalar mult: `0` = binary Shamir, `1` = Solinas JSF (0 ROM tables), `2` = interleaved 4-bit wNAF (0 ROM tables, **strictly opt-in** due to high RAM), `3` = interleaved left-to-right wMOF (ROM `G` table + RAM `Q` table, ~430–545 B less stack than `2`). |
| `uECC_VERIFY_G_WINDOW` | `4`..`8` | `G` ROM table width for `uECC_VERIFY_METHOD=3` (`2^(W-2)` affine points per curve). Default `4` at `L <= 5` (and `L6` on `msp430_sw mc` and `k256` GLV), `5` at `L6` elsewhere; `6..8` are opt-in. |
| `uECC_VERIFY_Q_WINDOW` | `3`..`5` | `Q` RAM table width for `uECC_VERIFY_METHOD=3` (`2^(W-2)-1` extra points on stack). Default `4`. (`3` reduces RAM delta vs. `VM=0` to `-41..+80 B`.) |
| `uECC_VERIFY_NO_FINAL_INV` | `0`, `1` | Checks Jacobian `X == r*Z^2` (or `(r+n)*Z^2`) mod `p` directly in `uECC_verify()`, avoiding the final `1/Z` inversion. |
| `uECC_MODN_MULT` | `0`, `1`, `2` | Montgomery mult mod `n`: `0` = word-serial C, `1` = full-width via `uECC_vli_mult()`, `2` = full-width with precomputed `1/n mod R` (`20–32 B` ROM/curve). On ARM UMAAL, `2` costs only `+4 B` in multi-curve builds (default `L >= 3`; `L >= 6` single-curve). Non-UMAAL ARM keeps `0`. |
| `uECC_ARM_P256_FUSED_MULTICURVE` | `0`, `1` | Enables fused `secp256r1` Montgomery mult/square in multi-curve ARM UMAAL builds (default `L >= 3`). |
| `uECC_ARM_P256_FUSED` | `0`, `1` | Enables fused `secp256r1` Montgomery mult/square (default at `L >= 2` when `uECC_ONLY_SECP256R1 || uECC_ARM_P256_FUSED_MULTICURVE`). |
| `uECC_SECP256K1_GLV` | `0`, `1` | `secp256k1` GLV endomorphism in `uECC_verify()`. Auto `1` at `L >= 6` when `uECC_ONLY_SECP256K1`; opt-in (`0`) otherwise. |
| `uECC_SECP256K1_GLV_ECDH` | `0`, `1` | Constant-time `secp256k1` GLV endomorphism in `uECC_shared_secret()` (requires `uECC_MULT_WINDOW != 0`). Auto `1` at `L >= 6` when `uECC_ONLY_SECP256K1`; opt-in (`0`) otherwise. |
| `uECC_PIC18_HELPERS` | `0`, `1` | Master override for `uECC_PIC18_ASM_CMP_UNSAFE` (`L >= 1`), `uECC_PIC18_ASM_SET` (`L >= 1`), `uECC_PIC18_ASM_ISZERO` (`L >= 2`), and `uECC_PIC18_ASM_CLEAR` (`L >= 5` `1c` / `L >= 6` `mc`). |
| `uECC_MSP430_HELPERS` | `0`, `1` | Master override for `uECC_MSP430_ASM_ISZERO` (`L >= 2` HWMULT, `L >= 5` SW) and `uECC_MSP430_ASM_SET` (`L >= 6` HWMULT). |
| `uECC_DBL_3M5S`, `uECC_MADD_HMV`, `uECC_SELW_TREE`, `uECC_MODHALF_SINGLE_PASS` | `0`, `1` | Low-level point-formula / selection selectors auto-tuned per target in `optimization-levels.inc`. |
| `uECC_PIC24_DSP` | `0`, `1` | **Opt-in** dsPIC30F/33F/33E/33C DSP engine (`__HAS_DSP__`). Non-reentrant (`64–68 B` static X/Y RAM), modifies `CORCON`/`DSRPAG`, clobbers `ACCA`/`ACCB`, may set `OA`/`OB`. |
| `uECC_DSPIC33A_DSP` | `0`, `1` | **Opt-in / experimental** dsPIC33A `MAC.L` DSP engine. Confirm unsigned 64->72-bit accumulator zero-extension on target silicon before production use. |
| `uECC_X25519_ASM_FE` | `0`, `1` | Per-architecture constant-time mod `2^255 - 19` assembly kernels for X25519 (`reduce512`, plus ARM `add`/`sub`/`cswap`/`mul_small`). Default `1` whenever `uECC_ASM_MMOD >= 1`. |
| `uECC_X25519_ARM_FUSED` | `0`, `1` | Fused ARM32/Thumb-2 `fe25519_mul` and `fe25519_sq` sharing a single stack frame and tail reduction with `FAST_MULT_ASM_8`/`FAST_SQUARE_ASM_8`. Default `1` at `L >= 2` (X25519-only) or `L >= 3` (multi-curve). |
| `uECC_X25519_X64_ASM` | `0`, `1` | Baseline x86-64 inline assembly (`mulq`/`addq`/`adcq`/`cmovcq`, no ADX/BMI2 required) for X25519 field ops. Default `1` at `L >= 2` on `uECC_x86_64` with `uECC_WORD_SIZE == 8` and GNU asm. |
| `uECC_X25519_USE_SAFEGCD` | `0`, `1` | Uses `uECC_vli_modInv()` (30-bit `uECC_SAFEGCD == 1`) instead of the constant-time Fermat addition chain (`z^(2^255-21)`) for X25519's final inversion. Default `1` when `uECC_SAFEGCD == 1` at `L >= 4` (or shared with Weierstrass). |

### 2C. Compile-Time Diagnostics

Non-MSVC builds emit `#error` for invalid settings (`uECC_SAFEGCD=1` on AVR/PIC18, `uECC_MULT_WINDOW` not in `{0,3,4}`, `uECC_COMB_TEETH` not in `{4,5}`, `uECC_FIXED_BASE_COMB > 3`, `uECC_VERIFY_G_WINDOW` outside `4..8`, `uECC_VERIFY_Q_WINDOW` outside `3..5`, `uECC_MMOD_COMPACT && uECC_CONSTANT_TIME`, `uECC_PIC24_DSP` without `__HAS_DSP__`) and `#warning` for strictly-lossy combinations (`uECC_SAFEGCD=2` on 32/64-bit non-Thumb-1, `uECC_SAFEGCD=1` on Thumb-1/MSP430/PIC24, `uECC_SAFEGCD=2` at `CT=0` without `SAFEGCD_VT` on Thumb-1/MSP430/PIC18, `uECC_P256_MONTGOMERY=1` with `!uECC_ASM_MMOD` on AVR/MSP430/PIC18/PIC24, and `uECC_MULT_WINDOW=3/4` or `uECC_SQUARE_FUNC=1` on ARM `secp160r1`-only builds).

---

## 3. Per-Architecture Feature Matrix (`L1`–`L6`)

Incremental additions at each level (`1c` = single-curve build, `mc` = multi-curve build; at `L6`, `uECC_ONLY_SECP256K1` additionally enables `uECC_SECP256K1_GLV=1` with `wG=4` and `uECC_SECP256K1_GLV_ECDH=1`):

| Target | L1 | L2 *(default)* | L3 | L4 | L5 | L6 *(max)* |
| --- | --- | --- | --- | --- | --- | --- |
| **ARM Cortex-M4** *(UMAAL)* | Compact L1 asm (unrolled `add/sub` if 1 word size) | `ASM_MMOD=1`, `MULT_UNROLL`, `MODADDSUB`, `P256_MONT` (+ fused P-256 if `1c`) | `t4T1` (8pt), `SEL=2+MLA` (**mc:** + `P256_FUSED_MC5`, `MODN=2`) | `SQ=1` *(0 if `p160`-only)*, `t4T2` (16pt), `GCD=1+VT` | **1c:** `t4T4` (32pt), `VM=3` (G4,Q4), `NFI=1`<br>**mc:** `VM=3` (G4,Q4), `NFI=1` | **1c:** `MODN=2`, `t5T4` (64pt), `MW=4` *(0 if `p160`)*, `wG=5`<br>**mc:** `t4T4` (32pt), `MW=4`, `wG=5` |
| **ARM Cortex-M3** *(non-UMAAL)* | Compact L1 asm | `ASM_MMOD=1`, `MULT_UNROLL`, `MODADDSUB`, `P256_MONT` (+ fused P-256 if `1c`) | `t4T1` (8pt), `SEL=2+MLA` | `SQ=1`, `t4T2` (16pt), `GCD=1+VT` | **1c:** `t5T2` (32pt), `VM=3` (G4,Q4), `NFI=1`<br>**mc:** `MW=3`, `VM=3` (G4,Q4), `NFI=1` | **1c:** `t5T4` (64pt), `MW=4` *(0 if `p160`)*, `wG=5`<br>**mc:** `t5T2` (32pt), `MW=4`, `wG=5` |
| **ARM Cortex-M0+** *(Thumb-1)* | Looped asm, `MODN=2` | `ASM_MMOD=1`, `ADDSUB_UNROLL`, `P256_MONT`, `SQ=1` (looped) | `t4T1` (8pt), `SEL=1` | **1c:** `MULT_UNROLL`, `t4T2` (16pt)<br>**mc:** `MULT_UNROLL` | **1c:** `t5T2` (32pt), `SEL=2`, `GCD=2+VT`, `VM=3` (G4,Q4), `NFI=1`<br>**mc:** `t4T2` (16pt), `SEL=2`, `GCD=2+VT`, `VM=3` (G4,Q4), `NFI=1` | **1c:** `t5T4` (64pt), `MW=4`, `wG=5`<br>**mc:** `t5T2` (32pt), `MW=4`, `wG=5` |
| **AVR** *(ATmega2560)* | Looped asm, `MODN=2` | `ASM_MMOD=1`, `P256_MONT`, `SQ=1` (looped) | `t4T1` (8pt) | **1c:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `t4T2` (16pt)<br>**mc:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0` | **1c:** `SQ=1`, `t5T2` (32pt), `VM=3` (G4,Q4), `NFI=1`<br>**mc:** `t5T2` (32pt), `GCD=2+VT`, `VM=3` (G4,Q4), `NFI=1` | **1c:** `MODADDSUB`, `AVR_UNROLL_MISC`, `t5T4` (64pt), `GCD=2+VT`, `MW=4`, `wG=5`<br>**mc:** `MODADDSUB`, `AVR_UNROLL_MISC`, `SQ=1`, `MW=4`, `wG=5` |
| **MSP430** *(MPY32/16)* | Looped asm, `MODN=2` | `ASM_MMOD=1`, `ADDSUB_UNROLL`, `MODADDSUB`, `P256_MONT`, `msp_isZero` | `t4T1` (8pt), `SEL=2` | **1c:** `MULT_UNROLL`, `t4T2` (16pt), `VM=1`, `NFI=1`<br>**mc:** `t4T2` (16pt), `VM=1`, `NFI=1` | **1c:** `SQ=1`, `t4T4` (32pt), `VM=3` (G4,Q4)<br>**mc:** `MULT_UNROLL` | **1c:** `t5T4` (64pt), `GCD=2+VT`, `MW=4`, `wG=5`, `msp_set`<br>**mc:** `SQ=1`, `t5T2` (32pt), `GCD=2+VT`, `MW=4`, `VM=3` (G5,Q4), `msp_set` |
| **MSP430** *(SW mult)* | Looped asm | `ASM_MMOD=1`, `SQ=1` (looped) | `t4T1` (8pt), `SEL=2` | **1c:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `MODN=2`, `t4T2` (16pt), `VM=1`<br>**mc:** `t4T2` (16pt), `VM=1`, `NFI=1` | **1c:** `MODADDSUB`, `P256_MONT`, `SQ=1`, `t5T2` (32pt), `VM=3` (G4,Q4), `msp_isZero`<br>**mc:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `MODN=2`, `msp_isZero` | **1c:** `t5T4` (64pt), `MW=4`, `wG=5`, `NFI=1`<br>**mc:** `MODADDSUB`, `P256_MONT`, `SQ=1`, `t5T2` (32pt), `MW=4`, `VM=3` (**G4**,Q4) |
| **PIC18** *(XC8)* | Looped asm, `MODN=2`, `p18_cmp`, `p18_set` | `ASM_MMOD=1`, `P256_MONT`, `SQ=1` (looped), `p18_isZero` | `t4T1` (8pt) | **1c:** `ASM_MMOD=2`, `MULT_UNROLL`, `SQ=0`, `t4T2` (16pt)<br>**mc:** `t4T2` (16pt), `VM=1` | **1c:** `SQ=1`, `t5T2` (32pt), `VM=3` (G4,Q4), `NFI=1`, `p18_clear`<br>**mc:** `ASM_MMOD=2`, `MULT_UNROLL`, `SQ=0` | **1c:** `t5T4` (64pt), `MW=4`, `wG=5`<br>**mc:** `SQ=1`, `t5T2` (32pt), `MW=4`, `VM=3` (G5,Q4), `NFI=1`, `p18_clear` |
| **16-bit PIC** *(PIC24/dsPIC)* | Looped asm | `ASM_MMOD=1`, `P256_MONT`, `SQ=1` (looped) | `t4T1` (8pt), `SEL=1` | **1c:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `MODN=2`, `t4T2` (16pt)<br>**mc:** `t4T2` (16pt), `VM=1` | **1c:** `SQ=1`, `t4T4` (32pt), `GCD=2+VT`, `VM=3` (G4,Q4)<br>**mc:** `MULT_UNROLL`, `ADDSUB_UNROLL`, `SQ=0`, `MODN=2` | **1c:** `t5T4` (64pt), `SEL=2`, `MW=4`, `wG=5`, `NFI=1`<br>**mc:** `SQ=1`, `t5T2` (32pt), `SEL=2`, `GCD=2+VT`, `MW=4`, `VM=3` (G5,Q4), `NFI=1` |
| **dsPIC33A** *(XC-DSC)* | Looped asm, `ASM_MMOD=1`, `P256_MONT` | `MULT_UNROLL`, `MODADDSUB` *(CT=1)*, `MODN=2` | `t4T1` (8pt), `SEL=2` | `t4T2` (16pt), `GCD=1+VT` | **1c:** `SQ=1`, `t4T4` (32pt), `VM=3` (G4,Q4)<br>**mc:** `t5T2` (32pt), `VM=3` (G4,Q4) | **1c:** `t5T4` (64pt), `MW=4`, `wG=5`, `NFI=1`<br>**mc:** `SQ=1`, `MW=4`, `wG=5`, `NFI=1` |
| **MIPS32** *(PIC32, XC32)* | Looped asm, `ASM_MMOD=1` | `MULT_UNROLL`, `P256_MONT` (**1c:** + `MODN=2`) | `t4T1` (8pt), `SEL=1`, `GCD=1` | `MODADDSUB`, `t4T2` (16pt), `GCD_VT=1` (**1c:** + `SQ=1`) | **1c:** `t4T4` (32pt), `SEL=2`, `VM=3` (G4,Q4)<br>**mc:** `MODN=2`, `t5T2` (32pt), `SEL=2`, `VM=3` (G4,Q4) | **1c:** `t5T4` (64pt), `MW=4`, `wG=5`<br>**mc:** `SQ=1`, `MW=4`, `wG=5`, `NFI=1` |
| **Generic C** *(x86-64, etc.)* | Fast C reductions, `P256_MONT`, `MODN=2` | `SQ=1`, `GCD=1` *(if `WORD_SIZE>=4`)* | `t4T1` (8pt), `SEL=1` | `t4T2` (16pt), `GCD_VT=1`, `VM=1` | `t5T2` (32pt), `MW=3`, `VM=3` (G4,Q4), `NFI=1` | `MW=4`, `wG=5` (**1c:** + `t5T4` 64pt) |

---

## 4. High-RAM Trade-Offs, `secp256k1` GLV & MSP430 48 KB Headroom

### 4A. Why `uECC_VERIFY_METHOD=2` (`wNAF4`) Stays Opt-In

`uECC_VERIFY_METHOD=2` requires **0 ROM tables** (`+620..+1,606 B` code) for `+22.7%..+30.3%` faster verification, making it high-ROI by Flash alone (`rA = 0.55–1.04`). However, storing both `{1,3,5,7}G` and `{1,3,5,7}Q` plus digit buffers in RAM raises `uECC_verify()` stack by **`+576..+816 B`** over `VM=0` — **`+432..+545 B` more than `uECC_VERIFY_METHOD=3` (`wQ=4`)** and **`+80..+208 B` above `uECC_MULT_WINDOW=4`'s ECDH stack** on 9 of 10 embedded targets (`arm_m4`, `arm_m3`, `arm_m0`, `avr`, `msp430_mpy32`, `msp430_sw`, `pic24`, `dspic33a`, `mips`). Keeping `VM=2` opt-in lets `L1 -> L6` climb smoothly in RAM; enable `-DuECC_VERIFY_METHOD=2` explicitly when multi-curve ROM is tighter than RAM.

### 4B. `secp256k1` GLV Measured Impact (Single-Curve `L6`)

Measured delta on `secp256k1`-only **L6** (`uECC_MULT_WINDOW=4`, `uECC_VERIFY_METHOD=3`, `uECC_VERIFY_G_WINDOW=4`) adding both `uECC_SECP256K1_GLV=1` and `uECC_SECP256K1_GLV_ECDH=1` (now enabled automatically at `L6` when `uECC_ONLY_SECP256K1`):

| Target | L6 without GLV (Code / RAM) | L6 with GLV (Code / RAM) | ΔCode | ΔRAM | ECDH Speedup | Verify Speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ARM Cortex-M4 | 16,204 B / 1,416 B | 17,396 B / 1,464 B | `+1,192 B` (`+7.4%`) | `+48 B` | **+36.4%** | **+36.9%** |
| ARM Cortex-M3 | 17,160 B / 1,416 B | 18,360 B / 1,464 B | `+1,200 B` (`+7.0%`) | `+48 B` | **+37.0%** | **+36.3%** |
| ARM Cortex-M0+ | 16,856 B / 1,468 B | 18,048 B / 1,520 B | `+1,192 B` (`+7.1%`) | `+52 B` | **+39.4%** | **+37.8%** |
| AVR (ATmega2560) | 35,154 B / 1,514 B | 38,382 B / 1,546 B | `+3,228 B` (`+9.2%`) | `+32 B` | **+39.5%** | **+38.3%** |
| MSP430 (MPY32) | 22,910 B / 1,270 B | 24,618 B / 1,306 B | `+1,708 B` (`+7.5%`) | `+36 B` | **+38.8%** | **+38.4%** |
| MSP430 (SW mult) | 22,748 B / 1,360 B | 24,486 B / 1,396 B | `+1,738 B` (`+7.6%`) | `+36 B` | **+42.1%** | **+39.5%** |
| PIC18 (XC8) | 40,198 B / 2,250 B | 43,598 B / 2,290 B | `+3,400 B` (`+8.5%`) | `+40 B` | **+37.6%** | **+37.3%** |
| 16-bit PIC (PIC24/dsPIC) | 35,301 B / 1,622 B | 37,722 B / 1,654 B | `+2,421 B` (`+6.9%`) | `+32 B` | **+38.9%** | **+37.9%** |
| dsPIC33A (XC-DSC) | 33,444 B / 1,856 B | 37,196 B / 1,880 B | `+3,752 B` (`+11.2%`) | `+24 B` | **+40.9%** | **+39.8%** |
| MIPS32 (PIC32, XC32) | 34,652 B / 1,688 B | 37,924 B / 1,744 B | `+3,272 B` (`+9.4%`) | `+56 B` | **+41.6%** | **+38.9%** |

*Why GLV is opt-in in multi-curve builds:* Both the generic and GLV code paths remain linked (`+1.4..+3.9 KB` for `GLV_ECDH` alone) with zero benefit to the other four curves. Also note `GLV + VM=3 (wG=4)` adds **`-4..+1 B`** peak RAM over `MW=4` (`+71 B` on PIC18 compiled stack), compared to `+258..+324 B` for `GLV + VM=2` and `+317..+424 B` for `GLV + VM=1`.

### 4C. MSP430F5529 48 KB (`49,152 B`) Small-Model ROM Verification (`mc5` L6)

 * **MSP430 MPY32 `mc5` L6:** `42,260 B` (`CT=0`, `+6,892 B` headroom) / **`42,804 B`** (`CT=1`, `+6,348 B` headroom), peak RAM `1,274 B`.
 * **MSP430 SW mult `mc5` L6:** `44,828 B` (`CT=0`, `+4,324 B` headroom) / **`46,890 B`** (`CT=1`, `+2,262 B` headroom), peak RAM `1,366 B`. (`msp430_sw mc5 L6` stays at `uECC_VERIFY_G_WINDOW=4` because `wG=5` overflows 48 KB when `CT=1`.)

---

## 5. Per-Architecture Measured Benchmarks (`L0`–`L6`)

All measurements below were captured directly from `test/bench.py` with `uECC_CONSTANT_TIME=0` (code = `.text` + `.rodata` or XC program memory; RAM = static `.data`/`.bss` + peak stack high-water mark across ECDH `E`, KeyGen `KG`, Sign `S`, and Verify `V`). Speedup (`vs. L1`) is the geometric mean across all four operations.

### ARM Cortex-M4

*Thumb-2 with `UMAAL` (`arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Os`, QEMU `mps2-an386` icount).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 6,344 B | — | 948 B | 427.79M | 427.78M | 428.38M | 499.55M | 0.01x |
| **L1** | 6,724 B | — | 848 B | 5.25M | 5.25M | 5.67M | 6.42M | **1.00x** |
| **L2** *(default)* | 7,408 B | `+10.2%` | 784 B | 827K | 826K | 893K | 1.10M | **6.21x** |
| **L3** | 9,084 B | `+22.6%` | 816 B | 828K | 341K | 407K | 1.10M | **9.43x** |
| **L4** | 10,936 B | `+20.4%` | 848 B | 749K | 239K | 268K | 939K | **12.22x** |
| **L5** | 12,964 B | `+18.5%` | 1,056 B | 749K | 214K | 243K | 724K | **13.73x** |
| **L6** | 16,968 B | `+30.9%` | 1,376 B | 642K | 193K | 214K | 700K | **15.24x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 7,928 B | — | 948 B | 427.79M | 427.78M | 428.38M | 499.55M | 0.02x |
| **L1** | 9,120 B | — | 824 B | 7.06M | 7.05M | 7.64M | 8.64M | **1.00x** |
| **L2** *(default)* | 12,056 B | `+32.2%` | 832 B | 953K | 951K | 1.02M | 1.26M | **7.29x** |
| **L3** | 15,992 B | `+32.6%` | 824 B | 896K | 366K | 428K | 1.19M | **11.86x** |
| **L4** | 20,296 B | `+26.9%` | 848 B | 808K | 254K | 275K | 1.00M | **15.53x** |
| **L5** | 22,108 B | `+8.9%` | 1,060 B | 808K | 254K | 275K | 775K | **16.57x** |
| **L6** | 28,648 B | `+29.6%` | 1,380 B | 690K | 226K | 248K | 752K | **18.33x** |

 * Single-word-size builds enable unrolled `add`/`sub`/`rshift1` at **L1**; multi-size builds enable them at **L2**.
 * Single-curve `secp256r1` uses fused Montgomery `mult`/`square` from **L2**; multi-curve builds enable `uECC_ARM_P256_FUSED_MULTICURVE=1` (`+480 B`) and `uECC_MODN_MULT=2` (`+4 B`, since `uECC_vli_mult` is already linked) at **L3**.
 * `secp160r1`-only builds keep `uECC_SQUARE_FUNC=0` and `uECC_MULT_WINDOW=0` at all levels (strictly lossy on 5x5 UMAAL — emit `#warning` if forced).

### ARM Cortex-M3

*Thumb-2 without `UMAAL` (`arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -Os`, QEMU `mps2-an385` icount).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 6,340 B | — | 948 B | 427.79M | 427.78M | 428.38M | 499.55M | 0.01x |
| **L1** | 6,720 B | — | 848 B | 5.25M | 5.25M | 5.67M | 6.42M | **1.00x** |
| **L2** *(default)* | 8,064 B | `+20.0%` | 780 B | 1.45M | 1.44M | 1.51M | 1.82M | **3.63x** |
| **L3** | 9,740 B | `+20.8%` | 812 B | 1.45M | 548K | 613K | 1.82M | **5.80x** |
| **L4** | 11,884 B | `+22.0%` | 848 B | 1.28M | 381K | 411K | 1.56M | **7.53x** |
| **L5** | 14,144 B | `+19.0%` | 1,052 B | 1.28M | 330K | 358K | 1.19M | **8.64x** |
| **L6** | 17,560 B | `+24.2%` | 1,372 B | 1.05M | 294K | 323K | 1.15M | **9.67x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 7,924 B | — | 948 B | 427.79M | 427.78M | 428.38M | 499.55M | 0.02x |
| **L1** | 9,116 B | — | 824 B | 7.06M | 7.05M | 7.64M | 8.64M | **1.00x** |
| **L2** *(default)* | 13,036 B | `+43.0%` | 832 B | 1.53M | 1.53M | 1.60M | 1.93M | **4.61x** |
| **L3** | 16,488 B | `+26.5%` | 864 B | 1.53M | 579K | 648K | 1.93M | **7.38x** |
| **L4** | 20,824 B | `+26.3%` | 872 B | 1.37M | 403K | 432K | 1.66M | **9.56x** |
| **L5** | 23,476 B | `+12.7%` | 1,096 B | 1.17M | 403K | 432K | 1.27M | **10.61x** |
| **L6** | 29,396 B | `+25.2%` | 1,416 B | 1.12M | 347K | 375K | 1.23M | **11.64x** |

 * Without `UMAAL`, `uECC_MODN_MULT` stays `0` at all levels (`+868 B` for `+0.5%` average gain).
 * Multi-curve builds step through `uECC_MULT_WINDOW=3` at **L5** before `4` at **L6**; `secp160r1`-only builds keep `uECC_MULT_WINDOW=0`.

### ARM Cortex-M0+

*Thumb-1 (`arm-none-eabi-gcc -mcpu=cortex-m0plus -mthumb -Os`, QEMU `mps2-an385` icount).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 6,456 B | — | 936 B | 510.88M | 510.87M | 511.61M | 596.62M | 0.02x |
| **L1** | 6,836 B | — | 820 B | 9.45M | 9.45M | 10.00M | 11.48M | **1.00x** |
| **L2** *(default)* | 7,432 B | `+8.7%` | 796 B | 7.09M | 7.09M | 7.21M | 8.21M | **1.36x** |
| **L3** | 9,056 B | `+21.9%` | 876 B | 7.09M | 2.40M | 2.52M | 8.21M | **2.32x** |
| **L4** | 10,900 B | `+20.4%` | 972 B | 4.56M | 1.32M | 1.42M | 5.40M | **3.87x** |
| **L5** | 13,812 B | `+26.7%` | 1,212 B | 4.54M | 1.08M | 1.16M | 4.03M | **4.59x** |
| **L6** | 17,316 B | `+25.4%` | 1,476 B | 3.54M | 961K | 1.04M | 3.91M | **5.22x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (icount) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 8,008 B | — | 936 B | 510.88M | 510.87M | 511.61M | 596.62M | 0.02x |
| **L1** | 9,256 B | — | 820 B | 11.60M | 11.60M | 12.32M | 14.17M | **1.00x** |
| **L2** *(default)* | 11,528 B | `+24.5%` | 796 B | 7.13M | 7.13M | 7.25M | 8.26M | **1.67x** |
| **L3** | 14,916 B | `+29.4%` | 876 B | 7.13M | 2.42M | 2.54M | 8.26M | **2.84x** |
| **L4** | 19,812 B | `+32.8%` | 972 B | 4.65M | 1.64M | 1.75M | 5.51M | **4.23x** |
| **L5** | 24,456 B | `+23.4%` | 1,212 B | 4.62M | 1.31M | 1.39M | 4.11M | **5.11x** |
| **L6** | 31,180 B | `+27.5%` | 1,484 B | 3.61M | 1.10M | 1.18M | 3.98M | **5.95x** |

 * Requires `-fomit-frame-pointer` (enabled at `-O1`+).
 * Row-loop `uECC_SQUARE_FUNC=1` at **L2** is size-generic (`+208 B` even across all 5 curves). Karatsuba unrolled `mult` + `square` activate at **L4**.
 * At **L5**, `uECC_SAFEGCD=2` is paired with `uECC_SAFEGCD_VT=1` (using `SAFEGCD=2` without `SAFEGCD_VT` at `CT=0` is slower and emits `#warning`).

### AVR (ATmega2560)

*`avr-gcc -mmcu=atmega2560 -Os`, cycle-accurate AVR simulator.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 13,552 B | — | 1,023 B | 3373.14M | 3373.09M | 3377.63M | 3938.79M | 0.02x |
| **L1** | 13,844 B | — | 950 B | 73.93M | 73.94M | 74.88M | 87.80M | **1.00x** |
| **L2** *(default)* | 15,022 B | `+8.5%` | 913 B | 52.94M | 52.95M | 53.88M | 61.94M | **1.40x** |
| **L3** | 17,582 B | `+17.0%` | 950 B | 52.95M | 18.01M | 18.95M | 61.94M | **2.38x** |
| **L4** | 21,886 B | `+24.5%` | 1,031 B | 24.61M | 7.05M | 7.80M | 30.14M | **5.45x** |
| **L5** | 27,266 B | `+24.6%` | 1,169 B | 22.33M | 5.53M | 6.27M | 20.27M | **6.92x** |
| **L6** | 35,078 B | `+28.7%` | 1,518 B | 17.14M | 4.55M | 4.93M | 18.75M | **8.40x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 15,376 B | — | 1,703 B | 3373.14M | 3373.09M | 3377.63M | 3938.83M | 0.02x |
| **L1** | 17,215 B | — | 1,719 B | 76.38M | 76.39M | 77.33M | 90.66M | **1.00x** |
| **L2** *(default)* | 22,115 B | `+28.5%` | 1,610 B | 52.95M | 52.96M | 53.89M | 61.94M | **1.45x** |
| **L3** | 26,285 B | `+18.9%` | 1,662 B | 52.95M | 18.01M | 18.95M | 61.94M | **2.46x** |
| **L4** | 38,199 B | `+45.3%` | 1,737 B | 24.67M | 8.85M | 9.57M | 30.22M | **5.05x** |
| **L5** | 49,679 B | `+30.1%` | 1,890 B | 24.33M | 5.70M | 6.09M | 22.46M | **6.81x** |
| **L6** | 64,043 B | `+28.9%` | 2,238 B | 17.20M | 5.16M | 5.54M | 18.81M | **8.16x** |

 * Requires `-O1` or higher. `uECC_SAFEGCD=1` is unsupported (`#error`); `uECC_P256_MONTGOMERY=1` without `uECC_ASM_MMOD` emits `#warning`.
 * `uECC_SQUARE_FUNC` is `1` at **L2–L3** (compact `+198 B` looped square), `0` at **L4** (when Karatsuba `mult` + unrolled `add`/`sub` enter), and `1` again at **L5** (`1c`) / **L6** (`mc`).

### MSP430 (MPY32)

*`msp430-elf-gcc -mmcu=msp430f5529 -Os` (`uECC_MSP430_HWMULT=32`, small model).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 8,586 B | — | 794 B | 2455.76M | 2455.71M | 2459.27M | 2867.74M | 0.01x |
| **L1** | 8,854 B | — | 676 B | 28.06M | 28.04M | 28.44M | 33.11M | **1.00x** |
| **L2** *(default)* | 9,738 B | `+10.0%` | 652 B | 11.33M | 11.33M | 11.60M | 13.56M | **2.46x** |
| **L3** | 11,634 B | `+19.5%` | 670 B | 11.33M | 4.00M | 4.27M | 13.56M | **4.10x** |
| **L4** | 14,838 B | `+27.5%` | 890 B | 9.54M | 2.75M | 3.01M | 9.47M | **5.61x** |
| **L5** | 18,288 B | `+23.3%` | 928 B | 9.02M | 2.32M | 2.57M | 8.21M | **6.40x** |
| **L6** | 23,636 B | `+29.2%` | 1,272 B | 7.26M | 1.96M | 2.18M | 7.87M | **7.43x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 10,456 B | — | 796 B | 2455.76M | 2455.71M | 2459.27M | 2867.75M | 0.01x |
| **L1** | 12,028 B | — | 704 B | 31.56M | 31.54M | 31.94M | 37.20M | **1.00x** |
| **L2** *(default)* | 14,456 B | `+20.2%` | 658 B | 11.54M | 11.54M | 11.83M | 13.81M | **2.72x** |
| **L3** | 18,110 B | `+25.3%` | 672 B | 11.55M | 4.07M | 4.36M | 13.81M | **4.52x** |
| **L4** | 20,856 B | `+15.2%` | 892 B | 11.55M | 3.28M | 3.56M | 11.40M | **5.27x** |
| **L5** | 27,076 B | `+29.8%` | 896 B | 9.78M | 2.81M | 3.09M | 9.69M | **6.16x** |
| **L6** | 42,260 B | `+56.1%` | 1,276 B | 7.41M | 2.24M | 2.46M | 8.03M | **7.75x** |

 * Devices with 16-bit `MPY16` (`uECC_MSP430_HWMULT=16`) share the same `L0`–`L6` ladder.
 * Multi-curve builds defer unrolled MPY `mult` from **L4** to **L5** (with `uECC_SQUARE_FUNC=0`, cutting the jump to `+29.8%`), then enable unrolled `square` at **L6** (`42,260 B` `CT=0` / `42,804 B` `CT=1`, fitting inside 48 KB small-model ROM).

### MSP430 (SW mult)

*`msp430-elf-gcc -mmcu=msp430f5529 -mhwmult=none -DuECC_MSP430_HWMULT=0 -Os`.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 8,758 B | — | 794 B | 2520.45M | 2520.40M | 2524.03M | 2943.26M | 0.04x |
| **L1** | 9,342 B | — | 676 B | 107.87M | 107.88M | 108.60M | 126.82M | **1.00x** |
| **L2** *(default)* | 10,178 B | `+8.9%` | 656 B | 78.49M | 78.50M | 79.22M | 88.55M | **1.39x** |
| **L3** | 12,228 B | `+20.1%` | 700 B | 78.49M | 25.19M | 25.92M | 88.55M | **2.44x** |
| **L4** | 14,466 B | `+18.3%` | 1,016 B | 53.31M | 14.38M | 14.86M | 52.35M | **4.05x** |
| **L5** | 18,712 B | `+29.4%` | 1,020 B | 48.04M | 10.44M | 10.91M | 42.03M | **5.14x** |
| **L6** | 22,648 B | `+21.0%` | 1,362 B | 36.29M | 9.16M | 9.64M | 40.43M | **5.93x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 10,628 B | — | 796 B | 2520.45M | 2520.40M | 2524.03M | 2943.26M | 0.04x |
| **L1** | 12,304 B | — | 702 B | 111.31M | 111.32M | 112.04M | 130.84M | **1.00x** |
| **L2** *(default)* | 14,788 B | `+20.2%` | 656 B | 78.49M | 78.50M | 79.22M | 88.55M | **1.43x** |
| **L3** | 18,518 B | `+25.2%` | 700 B | 78.49M | 25.19M | 25.92M | 88.55M | **2.52x** |
| **L4** | 21,244 B | `+14.7%` | 892 B | 78.49M | 20.36M | 21.09M | 72.05M | **2.94x** |
| **L5** | 29,222 B | `+37.6%` | 1,018 B | 53.49M | 14.43M | 14.92M | 52.26M | **4.17x** |
| **L6** | 44,828 B | `+53.4%` | 1,366 B | 36.52M | 10.50M | 10.99M | 42.00M | **5.66x** |

 * `uECC_P256_MONTGOMERY` is deferred until **L5** (`1c`) / **L6** (`mc`) because software multiplication dominates over Solinas vs. Montgomery reduction.
 * Multi-curve **L6** uses `uECC_VERIFY_G_WINDOW=4` so `uECC_CONSTANT_TIME=1` stays within MSP430F5529's 48 KB small-model ROM (`46,890 B`).

### PIC18 (XC8)

*Microchip XC8 v3.10 (`-mcpu=PIC18F57Q84 -O2`), program bytes & compiled-stack RAM.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 16,170 B | — | 1,548 B | 9768.11M | 9767.67M | 9782.31M | 11404.41M | 0.01x |
| **L1** | 17,620 B | — | 1,525 B | 88.01M | 88.01M | 88.67M | 104.01M | **1.00x** |
| **L2** *(default)* | 18,532 B | `+5.2%` | 1,508 B | 42.11M | 42.12M | 42.77M | 48.85M | **2.10x** |
| **L3** | 21,624 B | `+16.7%` | 1,645 B | 42.11M | 14.22M | 14.85M | 48.85M | **3.58x** |
| **L4** | 27,254 B | `+26.0%` | 1,844 B | 27.45M | 7.84M | 8.39M | 32.94M | **5.89x** |
| **L5** | 34,632 B | `+27.1%` | 1,860 B | 24.32M | 5.79M | 6.35M | 21.58M | **7.80x** |
| **L6** | 39,780 B | `+14.9%` | 2,282 B | 19.37M | 5.16M | 5.73M | 20.87M | **8.79x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 17,450 B | — | 1,576 B | 9768.11M | 9767.67M | 9782.31M | 11404.41M | 0.01x |
| **L1** | 21,534 B | — | 1,566 B | 88.01M | 88.02M | 88.68M | 104.01M | **1.00x** |
| **L2** *(default)* | 24,014 B | `+11.5%` | 1,542 B | 42.11M | 42.12M | 42.77M | 48.86M | **2.10x** |
| **L3** | 28,860 B | `+20.2%` | 1,673 B | 42.11M | 14.22M | 14.85M | 48.86M | **3.58x** |
| **L4** | 32,266 B | `+11.8%` | 1,751 B | 42.11M | 11.46M | 12.11M | 40.53M | **4.17x** |
| **L5** | 49,422 B | `+53.2%` | 1,950 B | 27.51M | 7.86M | 8.41M | 27.81M | **6.13x** |
| **L6** | 70,396 B | `+42.4%` | 2,317 B | 19.41M | 5.80M | 6.36M | 20.92M | **8.31x** |

 * XC8 overlays non-overlapping compiled-stack frames statically. `p18_cmp` + `p18_set` (`+38..+40 B`) are enabled at **L1**; `p18_isZero` at **L2**; `p18_clear` at **L5** (`1c`) / **L6** (`mc`).
 * Multi-curve builds defer Karatsuba `kmult` (`uECC_ASM_MULT_UNROLL=1` and `uECC_ASM_MMOD=2`) from **L4** to **L5**.

### 16-bit PIC (PIC24/dsPIC)

*Microchip XC16 v2.10 (`-mcpu=24FJ1024GB610 -O2`), 24-bit instruction-byte units.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 13,356 B | — | 1,202 B | 751.65M | 751.62M | 752.78M | 877.66M | 0.02x |
| **L1** | 13,884 B | — | 1,078 B | 16.40M | 16.40M | 16.58M | 19.47M | **1.00x** |
| **L2** *(default)* | 14,898 B | `+7.3%` | 1,060 B | 9.46M | 9.47M | 9.65M | 11.27M | **1.73x** |
| **L3** | 17,232 B | `+15.7%` | 1,062 B | 9.46M | 3.33M | 3.52M | 11.27M | **2.89x** |
| **L4** | 22,257 B | `+29.2%` | 1,068 B | 6.51M | 1.89M | 2.05M | 7.89M | **4.57x** |
| **L5** | 29,481 B | `+32.5%` | 1,288 B | 5.80M | 1.48M | 1.58M | 5.20M | **5.93x** |
| **L6** | 36,273 B | `+23.0%` | 1,622 B | 4.53M | 1.27M | 1.37M | 4.96M | **6.87x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 15,855 B | — | 1,202 B | 751.65M | 751.62M | 752.78M | 877.66M | 0.02x |
| **L1** | 17,598 B | — | 1,086 B | 16.51M | 16.52M | 16.70M | 19.61M | **1.00x** |
| **L2** *(default)* | 20,247 B | `+15.1%` | 1,064 B | 9.46M | 9.47M | 9.65M | 11.27M | **1.74x** |
| **L3** | 25,482 B | `+25.9%` | 1,062 B | 9.46M | 3.33M | 3.52M | 11.27M | **2.91x** |
| **L4** | 29,568 B | `+16.0%` | 1,264 B | 9.46M | 2.67M | 2.86M | 9.47M | **3.38x** |
| **L5** | 42,288 B | `+43.0%` | 1,266 B | 6.51M | 1.89M | 2.05M | 6.67M | **4.80x** |
| **L6** | 63,639 B | `+50.5%` | 1,622 B | 4.53M | 1.42M | 1.52M | 4.96M | **6.54x** |

 * Program memory is in XC16's 24-bit instruction-byte units (multiply by `2/3` for 16-bit instruction-word count). Multi-curve builds defer unrolled `mult`/`add`/`sub`/`modAdd`/`modSub` from **L4** to **L5**.
 * On dsPIC30F/33F/33E/33C parts (`__HAS_DSP__`), opt-in `-DuECC_PIC24_DSP=1` delivers `-38%..-56%` execution time and `-99..-4,281 B` smaller code on dsPIC33CK (non-reentrant, `64–68 B` static X/Y RAM).

### dsPIC33A (XC-DSC)

*Microchip XC-DSC v4.00 (`-mcpu=33AK128MC106 -O2`), 32-bit DSC core.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 19,252 B | — | 1,440 B | 434.25M | 434.24M | 434.90M | 507.04M | 0.01x |
| **L1** | 18,532 B | — | 1,232 B | 3.33M | 3.33M | 3.43M | 4.00M | **1.00x** |
| **L2** *(default)* | 19,272 B | `+4.0%` | 1,232 B | 2.16M | 2.15M | 2.25M | 2.63M | **1.53x** |
| **L3** | 22,784 B | `+18.2%` | 1,224 B | 2.16M | 793K | 885K | 2.63M | **2.49x** |
| **L4** | 24,992 B | `+9.7%` | 1,344 B | 2.09M | 587K | 620K | 2.45M | **3.00x** |
| **L5** | 28,240 B | `+13.0%` | 1,544 B | 2.02M | 500K | 534K | 1.85M | **3.51x** |
| **L6** | 34,092 B | `+20.7%` | 1,868 B | 1.63M | 431K | 465K | 1.78M | **4.02x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (cycles) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 21,664 B | — | 1,440 B | 434.25M | 434.24M | 434.90M | 507.04M | 0.01x |
| **L1** | 24,432 B | — | 1,236 B | 3.33M | 3.33M | 3.43M | 4.01M | **1.00x** |
| **L2** *(default)* | 27,088 B | `+10.9%` | 1,236 B | 2.16M | 2.15M | 2.25M | 2.64M | **1.53x** |
| **L3** | 32,764 B | `+21.0%` | 1,236 B | 2.16M | 795K | 887K | 2.64M | **2.48x** |
| **L4** | 36,636 B | `+11.8%` | 1,356 B | 2.09M | 588K | 621K | 2.46M | **3.00x** |
| **L5** | 43,512 B | `+18.8%` | 1,540 B | 2.09M | 502K | 536K | 1.94M | **3.44x** |
| **L6** | 49,568 B | `+13.9%` | 1,860 B | 1.64M | 488K | 522K | 1.78M | **3.78x** |

 * `uECC_ASM_MMOD=1` and `uECC_P256_MONTGOMERY=1` are active from **L1** (`+8 B` single-curve for `+16%` speed). Unrolled CT `modAdd`/`modSub` activates automatically at `L >= 2` when `uECC_CONSTANT_TIME=1`.
 * Opt-in `-DuECC_DSPIC33A_DSP=1` uses `MAC.L` (`-28%..-37%` time and `-596..-984 B` smaller in simulation); confirm on target silicon before production use.

### MIPS32 (PIC32, XC32)

*Microchip XC32 v5.10 (`-mprocessor=32MX795F512L -O2`), QEMU `4KEc` instructions.*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | *sim timeout* | — | — | — | — | — | — | — |
| **L1** | 16,632 B | — | 888 B | 4.97M | 4.96M | 5.12M | 5.90M | **1.00x** |
| **L2** *(default)* | 20,056 B | `+20.6%` | 896 B | 2.88M | 2.88M | 3.03M | 3.46M | **1.71x** |
| **L3** | 24,276 B | `+21.0%` | 924 B | 2.78M | 909K | 955K | 3.15M | **3.15x** |
| **L4** | 26,896 B | `+10.8%` | 976 B | 2.44M | 652K | 683K | 2.81M | **3.95x** |
| **L5** | 30,404 B | `+13.0%` | 1,376 B | 2.44M | 563K | 595K | 2.15M | **4.54x** |
| **L6** | 35,720 B | `+17.5%` | 1,688 B | 1.87M | 482K | 513K | 2.09M | **5.27x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (insns) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | *sim timeout* | — | — | — | — | — | — | — |
| **L1** | 22,104 B | — | 888 B | 4.97M | 4.96M | 5.12M | 5.90M | **1.00x** |
| **L2** *(default)* | 27,168 B | `+22.9%` | 864 B | 2.94M | 2.93M | 3.09M | 3.53M | **1.68x** |
| **L3** | 32,608 B | `+20.0%` | 904 B | 2.83M | 927K | 978K | 3.21M | **3.08x** |
| **L4** | 38,900 B | `+19.3%` | 924 B | 2.56M | 682K | 719K | 2.96M | **3.77x** |
| **L5** | 47,232 B | `+21.4%` | 1,240 B | 2.51M | 562K | 594K | 2.22M | **4.47x** |
| **L6** | 54,632 B | `+15.7%` | 1,696 B | 1.87M | 549K | 580K | 2.07M | **4.96x** |

 * Constant-time `uECC_ASM_MMOD=1` is active from **L1**; scheduled constant-time assembly `uECC_SAFEGCD=1` enters at **L3** (`+VT` at **L4**). microMIPS (PIC32MM) code is ~25–30% smaller.
 * `uECC_VERIFY_NO_FINAL_INV` stays `0` on single-curve MIPS (`rA = 6.73`), enabled at **L6** in multi-curve builds.

### x86-64 (Generic C)

*`gcc -O2` on x86-64 Linux (`uECC_WORD_SIZE=8`, min wall time in us).*

**Single-curve `secp256r1`** (`uECC_CONSTANT_TIME=0`):

| Level | Code | Step ΔCode | Peak RAM | ECDH (us) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 19,992 B | — | 1,616 B | 15156.4 us | 15132.4 us | 15208.9 us | 17689.4 us | 0.02x |
| **L1** | 21,072 B | — | 1,432 B | 291.0 us | 291.1 us | 303.2 us | 299.6 us | **1.00x** |
| **L2** *(default)* | 21,976 B | `+4.3%` | 1,608 B | 270.2 us | 269.6 us | 274.4 us | 269.6 us | **1.09x** |
| **L3** | 25,304 B | `+15.1%` | 1,576 B | 269.6 us | 87.4 us | 91.9 us | 268.4 us | **1.91x** |
| **L4** | 27,127 B | `+7.2%` | 1,880 B | 269.2 us | 68.4 us | 72.3 us | 220.0 us | **2.26x** |
| **L5** | 32,839 B | `+21.1%` | 2,016 B | 218.2 us | 57.4 us | 60.9 us | 202.8 us | **2.66x** |
| **L6** | 35,279 B | `+7.4%` | 2,304 B | 204.4 us | 50.0 us | 53.4 us | 188.2 us | **2.94x** |

**All 5 curves enabled (`mc5`, timed on `secp256r1`):**

| Level | Code | Step ΔCode | Peak RAM | ECDH (us) | KeyGen | Sign | Verify | Speedup vs. L1 |
| :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **L0** | 23,024 B | — | 2,384 B | 15127.6 us | 15166.5 us | 15146.9 us | 17646.9 us | 0.02x |
| **L1** | 27,389 B | — | 2,328 B | 292.0 us | 291.3 us | 302.9 us | 306.0 us | **1.00x** |
| **L2** *(default)* | 27,917 B | `+1.9%` | 2,504 B | 270.5 us | 269.9 us | 274.2 us | 275.5 us | **1.09x** |
| **L3** | 33,229 B | `+19.0%` | 2,472 B | 271.9 us | 88.6 us | 92.1 us | 278.3 us | **1.89x** |
| **L4** | 37,087 B | `+11.6%` | 2,824 B | 269.1 us | 69.2 us | 72.6 us | 220.7 us | **2.27x** |
| **L5** | 46,788 B | `+26.2%` | 3,056 B | 217.0 us | 56.7 us | 60.4 us | 193.4 us | **2.72x** |
| **L6** | 48,396 B | `+3.4%` | 3,312 B | 203.7 us | 56.9 us | 60.5 us | 189.9 us | **2.77x** |

 * All generic C platforms (`uECC_x86_64`, `uECC_arm64`, `uECC_x86`, `uECC_arch_other`) share these defaults (`uECC_SAFEGCD=1` requires `uECC_WORD_SIZE >= 4`).
 * Even on host platforms, `uECC_VERIFY_METHOD=2` (`wNAF4`) is kept opt-in; **L5–L6** use `uECC_VERIFY_METHOD=3` (`wMOF`).

---

## 5. Opt-In X25519 Benchmarks (`L0`–`L6`)

Measured with `uECC_SUPPORTS_x25519=1` and all Weierstrass curves disabled (`uECC_CONSTANT_TIME=0`, RFC 7748 §6.1 vectors). Note that X25519 uses no lookup tables, so `L3` matches `L2` in standalone builds (and `L5`/`L6` match `L4` on 32/64-bit targets where unrolled multiply/square and SafeGCD are already active by `L4`). With `uECC_CONSTANT_TIME=1`, `L0`–`L2` timings are identical and `L4`–`L6` add only ~`12–15K` cycles/icount (~`1.0 us` on x86-64) for constant-time `uECC_SAFEGCD_VT=0` inversion.

| Architecture | Unit | L0 | L1 | L2 *(default)* | L4 | L5 / L6 *(max)* | Peak RAM (L2 -> L6) |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **ARM Cortex-M4** | icount | 1,628 B<br>3.91M / 3.60M | 1,632 B<br>3.08M / 2.84M | 2,184 B<br>**533K** / 502K | 3,548 B<br>**484K** / 454K | 3,548 B<br>**484K** / 454K | 568 -> 644 B |
| **ARM Cortex-M3** | icount | 1,644 B<br>3.91M / 3.60M | 1,652 B<br>3.08M / 2.84M | 2,836 B<br>**954K** / 883K | 4,444 B<br>**782K** / 712K | 4,444 B<br>**782K** / 712K | 564 -> 644 B |
| **ARM Cortex-M0+** | icount | 1,688 B<br>15.06M / 13.76M | 1,628 B<br>7.09M / 6.57M | 1,796 B<br>**4.95M** / 4.54M | 3,084 B<br>**3.29M** / 3.10M | 3,084 B<br>**3.29M** / 3.10M | 588 -> 652 B |
| **AVR (ATmega2560)** | cycles | 2,888 B<br>102.1M / 92.8M | 2,664 B<br>42.6M / 39.0M | 2,740 B<br>**36.2M** / 32.8M | 6,426 B<br>**17.8M** / 16.7M | 9,022 B<br>**15.5M** / 14.5M | 513 -> 595 B |
| **MSP430 (MPY32)** | cycles | 2,348 B<br>44.0M / 40.1M | 2,240 B<br>10.3M / 9.67M | 2,476 B<br>**8.49M** / 8.06M | 4,562 B<br>**7.21M** / 6.91M | 6,460 B<br>**6.71M** / 6.40M | 508 -> 544 B |
| **MSP430 (SW mult)** | cycles | 2,422 B<br>330.2M / 296.2M | 2,534 B<br>68.8M / 62.4M | 2,994 B<br>**54.8M** / 48.4M | 4,630 B<br>**41.2M** / 37.5M | 6,762 B<br>**36.6M** / 33.0M | 516 -> 628 B |
| **PIC18 (XC8)** | cycles | 5,670 B<br>332.6M / 301.4M | 5,458 B<br>45.6M / 42.5M | 5,766 B<br>**33.0M** / 30.8M | 10,590 B<br>**23.8M** / 22.9M | 14,410 B<br>**20.7M** / 19.8M | 726 -> 925 B |
| **16-bit PIC (PIC24)** | cycles | 3,840 B<br>16.8M / 15.4M | 3,732 B<br>7.26M / 6.71M | 3,888 B<br>**6.61M** / 6.08M | 7,743 B<br>**4.69M** / 4.38M | 9,984 B<br>**4.04M** / 3.74M | 654 -> 656 B |
| **dsPIC33A (XC-DSC)** | cycles | 5,496 B<br>5.70M / 5.23M | 5,228 B<br>2.41M / 2.25M | 6,084 B<br>**1.57M** / 1.49M | 8,080 B<br>**1.46M** / 1.39M | 8,884 B<br>**1.41M** / 1.33M | 704 -> 820 B |
| **MIPS32 (PIC32)** | insns | 3,268 B<br>5.38M / 4.93M | 3,444 B<br>2.99M / 2.77M | 4,724 B<br>**1.68M** / 1.59M | 7,856 B<br>**1.50M** / 1.42M | 7,856 B<br>**1.50M** / 1.42M | 624 -> 668 B |
| **x86-64 (`gcc -O2`)** | us | 3,849 B<br>122.5 / 117.7 | 4,281 B<br>61.9 / 57.3 | 4,569 B<br>**44.4** / 39.6 | 6,689 B<br>**41.3** / 36.4 | 6,689 B<br>**41.2** / 36.4 | 648 -> 940 B |

*Each cell shows standalone code size (`uECC.o` `.text` + `.rodata`, or full-image program space on PIC18/PIC24/dsPIC33A) and `ECDH / KeyGen` time.*

When X25519 is added alongside existing Weierstrass curves (`secp256r1` or all 5 default curves), it shares the 256-bit multiplier/squarer and SafeGCD routines, adding only **+1.35 KB** (Cortex-M0+), **+1.7–2.3 KB** (Cortex-M4), **+2.0 KB** (MSP430), **+2.5–2.6 KB** (AVR / MIPS), or **+3.8–3.9 KB** (x86-64), and **+0 B** when disabled (`uECC_SUPPORTS_x25519=0`).
