# Custom Cycle-Accurate Simulators for micro-ecc

This directory contains five fast, self-contained C instruction-set simulators used to functionally test, benchmark, and verify constant-time execution of `micro-ecc` on embedded architectures where QEMU either does not exist (`MSP430`, `PIC18`, `PIC24`/`dsPIC33`, `dsPIC33A`) or does not model hardware instruction cycle counts (`AVR`).

Each simulator compiles cleanly with a standard host C compiler (`gcc` or `clang`) and has no runtime dependencies beyond libc. The Python test and benchmark scripts in `test/` build them automatically on demand into a temporary build cache; you can also build them manually with `make`.

## Quick Build

```bash
make -C test/simulators          # builds all simulators into test/simulators/build/
make -C test/simulators clean
```

## Summary & Verification Matrix

All five simulators were verified against official processor reference manuals and cross-checked against public reference simulators (**QEMU**, **GNU `msp430-elf-run`**, and **Microchip MPLAB X v6.35 `mdb`**):

| Architecture | Simulator(s) | Processor Documentation | Public Reference Cross-Check | Accuracy & Verification Summary | Detailed Guide |
| --- | --- | --- | --- | --- | --- |
| **AVR (AVRe+ / ATmega2560)** | `avr/avr_full_sim.c`, `avr_prof_sim.c`, `avr_isr_sim.c` | Microchip **DS40002198** (AVR ISA Manual); **DS40002211** (ATmega2560 Datasheet, Sec. 36) | `qemu-system-avr -M mega2560` | **97/97** datasheet cycle-table checks pass (0 mismatches); **byte-identical output** vs. `qemu-system-avr` across ~3,000 directed ISA flag/edge-case tests and full `micro-ecc` keygen + ECDH + sign + verify. | [avr/README.md](avr/README.md) |
| **MSP430 / MSP430X** | `msp430/msp430sim.c` (classic + CPUXv1 + CPUXv2, MPY16/MPY32) | TI **SLAU049F** (x1xx), **SLAU144K** (x2xx/CPUXv1), **SLAU208Q** (x5xx/x6xx CPUXv2 + MPY32), **SLAU367P** (FR5xx/6xx) | `msp430-elf-run` (GNU GDB sim) | **4,136/4,136** datasheet cycle checks pass (1,390 classic + 2,746 CPUX v1/v2); **3,880** MPY32 checks + `--mpy-check` latency verifier; 218/218 classic regressions and 200+ random/C differential tests match `msp430-elf-run` (excluding documented GDB-sim bugs). | [msp430/README.md](msp430/README.md) |
| **PIC18** | `pic18/pic18sim.c` (`egg` & `cpu_pic18f_v6`, 509 devices) | Microchip **DS40002213** (Q84), **DS40001919** (K42), **DS40001412** (K22), **DS39500A** (PIC18 FRM Sec. 31) | MPLAB X v6.35 `mdb` (`--mdb-compat`) | **60/60** validation runs (20 programs × 3 devices: Q84/K42/K22) match `mdb` on result, hash, and **exact cycle count**; live `mdb` check on `micro-ecc` `asm_pic18.inc` (`PIC18F57Q84`) matched **2,888,940 cycles** and state hash identically (~70x faster than `mdb`). | [pic18/README.md](pic18/README.md) |
| **PIC24 / dsPIC33** | `pic24/pic24sim.c` (PIC24F/H/E, dsPIC30F, dsPIC33F/E/C, ~770 devices) | Microchip **DS70000157G** (16-bit PRM), **DS70359** (E CPU), **DS70595** (E Data Mem), **DS70005158** (Enhanced CPU) | MPLAB X v6.35 `mdb` (`--mdb-compat`) | **132/132** runs across 5 devices x XC16/XC-DSC match `mdb` results/hashes; **115/132** match exact cycles (every classic-core run and **every `micro-ecc` run exact**, including live `mdb` match at **999,224 cycles**; 17 remaining diffs are documented E/C `MOV.D` quirks). | [pic24/README.md](pic24/README.md) |
| **dsPIC33A** | `pic33a/pic33asim.c` (`cpu_p33a_isa_v1`, 60 devices) | Microchip **DS70005540C** (dsPIC33A PRM, Table 2-2 + RAW pointer stalls) | MPLAB X v6.35 `mdb` (`--mdb-compat`) | **Exact cycle count match on every C and `micro-ecc` program** (including live `mdb` check at **8,962,499 cycles**); **2,791/2,935** directed ISA tests match `mdb` identically (144 documented `DIVFL`/fractional-DSP `mdb` quirks). | [pic33a/README.md](pic33a/README.md) |

---

## How to Use Each Simulator

### 1. AVR (`avr_full_sim`, `avr_prof_sim`, `avr_isr_sim`)
* **Input:** Raw binary image produced by `avr-objcopy -O binary prog.elf prog.bin` (ATmega2560 / AVRe+ 22-bit PC model).
* **Usage:**
  ```bash
  avr-gcc -mmcu=atmega2560 -Os -std=gnu99 bench.c -o bench.elf
  avr-objcopy -O binary bench.elf bench.bin
  ./test/simulators/build/avr_full_sim bench.bin [cycle_limit]
  ```
* **MMIO test ports:** `0x00C6` (`UDR0`) writes bytes to stdout (with `0x00C0` `UCSR0A` reporting `UDRE0` ready), `0x00F0` latches start cycles, `0x00F1` prints elapsed cycles, `0x00FF` exits with the written status byte. `avr_prof_sim` (`AVR_PROF=<file>`) records per-PC cycle histograms, and `avr_isr_sim` (`ISR_LO`/`ISR_HI`) checks ISR stack safety.
* See [avr/README.md](avr/README.md) for full details and differences from `qemu-system-avr`.

### 2. MSP430 / MSP430X (`msp430sim`)
* **Input:** ELF executable from `msp430-elf-gcc` (auto-detects classic MSP430 vs. MSP430X CPUX from ELF flags).
* **Usage:**
  ```bash
  # MSP430F5529 (CPUXv2 + MPY32 at 0x04C0) with MPY result-latency checking:
  ./test/simulators/build/msp430sim -r -X2 --mpy=32 --mpy-base=0x4C0 --mpy-check prog.elf [cycle_limit]

  # Classic / CPUXv1 with MPY16 at 0x0130:
  ./test/simulators/build/msp430sim -r -X1 --mpy=16 --mpy-base=0x130 prog.elf

  # Software multiplication (no hardware multiplier):
  ./test/simulators/build/msp430sim -r -X2 --mpy=none prog.elf
  ```
* **Flags:** `-p` enables profiling (`MSP_PROF=<file>`), `-i` enables ISR-safety checking, `-r` enables raw cycle-marker output (`0x01F0` start, `0x01F1` stop, `0x01F2` putchar, `0x01FF` exit), `-s` prints summary stats.
* See [msp430/README.md](msp430/README.md) for full details.

### 3. PIC18 (`pic18sim`)
* **Input:** XC8 `.hex` (with companion `.sym` for symbol markers; passing `prog.elf` or `prog` resolves to `prog.hex`).
* **Usage:**
  ```bash
  ./test/simulators/build/pic18sim -d PIC18F57Q84 --mark _mark --done _done prog.elf
  ```
* **Output:** Prints `@_mark <cycles>` on each hit of `--mark` and `result=<v> expected=<v> cycles=<n>` when `--done` is reached. Pass `--mdb-compat` to match MPLAB X `mdb`'s minor deviations from the datasheet (such as 1-cycle PCL writes).
* See [pic18/README.md](pic18/README.md) for all 509 supported devices and flags.

### 4. PIC24 / dsPIC33 (`pic24sim`)
* **Input:** XC16 or XC-DSC `.elf` (or `.hex` plus `.elf` for symbols; 16-bit cores: PIC24F/H/E, dsPIC30F, dsPIC33F/E/C).
* **Usage:**
  ```bash
  ./test/simulators/build/pic24sim -d PIC24FJ1024GB610 --mark _mark --done _done prog.elf
  ```
* **Flags:** Supports `--stack` (peak stack usage), `--print _sym` to inspect global variables at exit, `--mdb-compat` for MPLAB X v6.35 cycle compatibility, and `-s` for statistics.
* See [pic24/README.md](pic24/README.md) for details.

### 5. dsPIC33A (`pic33asim`)
* **Input:** XC-DSC `.elf` or `.hex` (32-bit `dsPIC33AK` cores).
* **Usage:**
  ```bash
  ./test/simulators/build/pic33asim -d dsPIC33AK128MC106 --mark _mark --done _done prog.elf
  ```
* **Flags:** Supports `--stack` (peak stack usage), `--print _sym`, `--mdb-compat` (Timer1-measured MPLAB X `mdb` timings instead of PRM Table 2-2 cache-hit defaults), and `-s`.
* See [pic33a/README.md](pic33a/README.md) for details.

---

## Verification Methodology Details

1. **AVR:** Every instruction and addressing mode was checked against DS40002198 and DS40002211 Section 36 using an independent 97-case cycle-table test (catching and fixing an initial +1 cycle discrepancy on 1-word `RCALL`/`ICALL`/`EICALL`, missing `FMUL*` and `WDR` handlers, SRAM/PC wraparound masking, and indirect-store MMIO routing in `avr_full_sim`/`avr_prof_sim`). Semantics and flags were then differentially tested against `qemu-system-avr -M mega2560` across ~3,000 directed ALU/shift/multiply/`LPM` edge cases and full `micro-ecc` operations with byte-identical output. (Empirical checks confirmed `qemu-system-avr` advances uniformly per instruction under `-icount` rather than per hardware cycle, motivating `avr_full_sim` for benchmarks and CT timing checks.)
2. **MSP430 / MSP430X:** Cycle timing was checked against independently transcribed SLAU049F (classic, 1,390 cases) and SLAU144K/SLAU208Q (CPUXv1/v2, 2,746 cases) tables with zero mismatches. Semantics were verified via assembly self-tests (classic + 20-bit CPUX), 3,880 MPY32 checks (including SLAU208 worked examples and `--mpy-check` pipeline latency checks), ISR safety tests, and 200+ random/C differential runs against `msp430-elf-run`.
3. **PIC18 / PIC24 / dsPIC33A:** All three simulators model the official Microchip instruction-set manuals by default and provide `--mdb-compat` to reproduce MPLAB X v6.35 `mdb` simulator behavior. Validation suites compiled real XC8/XC16/XC-DSC C programs, directed assembly ISA tests, and `micro-ecc` workloads across representative devices (`PIC18F57Q84`/`47K42`/`46K22`, `PIC24FJ1024GB610`/`HJ256GP610A`, `dsPIC33EP512MU810`/`CK256MP508`, `dsPIC33AK128MC106`/`512MPS512`) and cross-checked final state hashes and exact cycle counts directly against live MPLAB X `mdb` runs.

## Note on ARM Cortex-M & MIPS32 (PIC32M)

ARM and MIPS32 do not use custom simulators in this directory:
* **ARM Cortex-M** runs on `qemu-system-arm` (`mps2-an385` / `mps2-an386`) using `test/harness/mps2.ld` and SysTick under `-icount shift=0` (measuring executed instruction counts).
* **MIPS32 (PIC32M)** runs XC32 binaries on `qemu-mipsel -cpu 4KEc` using `test/harness/pic32_crt0.S` and `test/harness/pic32_qemu.ld`, with `test/harness/qcount.c` counting executed instructions between `@mark` addresses.
