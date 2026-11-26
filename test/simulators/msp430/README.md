# msp430sim: a cycle-accurate MSP430 / MSP430X simulator

`msp430sim` is a fast, cycle-accurate simulator for the classic MSP430 CPU
(MSP430x1xx/x2xx/x4xx "CPU") and the MSP430X CPU (CPUX: F5xx/F6xx/FRxx =
CPUXv2, and F2xx/F4xx X devices = CPUXv1, see [CPUX mode](#cpux-msp430x-mode)).
It runs micro-ecc benchmarks and tests in the same way as the AVR tools
(`avr_full_sim`, `avr_prof_sim`, `avr_isr_sim`). One binary has three modes:
plain, profiler and ISR-safety checker. Each mode (and each CPU) has its own
specialised interpreter loop. The classic core is unchanged by the CPUX
work: `regress_classic.sh` checks that every classic ELF of the test suite
gives byte-identical output and cycle counts to the pre-CPUX simulator
(`orig/`).

## Files

| File | What it is |
|---|---|
| `msp430sim.c`, `msp430sim_core.inc` | The simulator and the classic core. The core is `#include`d three times, once per mode. The classic cycle tables and choices are in the header comment of `msp430sim.c`. |
| `msp430x.inc`, `msp430x_core.inc` | CPUX support: decoder, MPY32/MPY16 engine, I/O, ELF CPU detection, and the CPUX core (`#include`d three times). The CPUX cycle tables are in the header comment of `msp430x.inc`. |
| `gen_ld.py` → `f5529_big*.ld`, `fr5994_big*.ld` | Enlarged CPUX linker scripts (see [Linker scripts](#linker-scripts-for-big-cpux-images)). |
| `cycle_test_x.py` | CPUX table-driven cycle test: 2746 cases, each checked against both the CPUXv2 (SLAU208) and CPUXv1 (SLAU144) tables, typed in independently. |
| `sim_test_x.S` | CPUX self-checking semantics (register write rules, 16/20-bit index wraparound, RPT/ZC, PUSHM/POPM, CALLA/RETA, RETI 20-bit, SP above 64 KB, symbolic modes, RRxM, address instructions, ...). |
| `isr_test_x.S` | ISR checker test with a 20-bit SP (PUSHM.A, CALLA, PUSHX.A). |
| `mpy32_test.c`, `mpychk_test.S` | MPY32 register tests (3880 checks, incl. the SLAU208 worked examples) and the `--mpy-check` result-timing test. |
| `rand_diff_x.py`, `snip_x.py`, `bisect_x.py` | CPUX random differential test vs msp430-elf-run; a snippet runner and a bisector used to find the msp430-elf-run bugs. |
| `ctest_x.c`, `c_diff_x.sh` | CPUX C differential tests (F5529 small/large, f5series/none, code above 64 KB, FR5994 data and stack above 64 KB, F2618 CPUXv1). |
| `uecc_x.sh` | micro-ecc `test_msp.c` on the F5529 (small/large × f5series/none), compared with msp430-elf-run. |
| `regress_classic.sh`, `orig/` | Classic-mode regression against the pre-CPUX simulator source in `orig/`. |
| `f1611_bigflash.ld` | MSP430F1611 linker script with **enlarged flash**: RAM 0x1100-0x38FF (10 KB), flash 0x3900-0xFFDF (49.7 KB). |
| `cycle_test.py` | Table-driven cycle test (1390 cases). It builds `build/cyc_test.S` and compares against SLAU049 tables that are typed in again, separately from the simulator. |
| `sim_test.S` | Self-checking semantic tests for things msp430-elf-run gets wrong or doesn't model (V flag, SXT carry, symbolic mode, MPY16 MAC/SUMEXT/RESHI, etc.). Prints `PASS`. |
| `isr_test.S` | Positive and negative tests for the ISR checker. The expected report is in the comments. |
| `rand_diff.py` | Differential test: random instruction streams, msp430sim vs msp430-elf-run. |
| `ctest.c`, `c_diff.sh` | Differential test with C programs (CRC, qsort, mul/div at 16/32/64 bits, function pointers, setjmp, sprintf/malloc, soft-float, direct MPY16 access) at -O0/1/2/s × `-mhwmult=16bit`/`none`. Also runs micro-ecc `test_msp.c`. |
| `run_all_tests.sh` | Builds the simulator and runs everything. |
| `uecc_snap/` | Read-only snapshot of `$S/micro-ecc` plus `test_msp.c`, used by the tests. |

## Processor Documentation References

* **MSP430x1xx Family User's Guide (TI SLAU049F)** — Chapter 3 (classic MSP430 CPU ISA & cycle tables) and Chapter 7 (16-bit hardware multiplier `MPY16`).
* **MSP430x2xx Family User's Guide (TI SLAU144K)** — Chapter 4 (CPUXv1 ISA & cycle tables for `-X1`, e.g. MSP430F2618) and Chapter 11 (`MPY16`).
* **MSP430x5xx and MSP430x6xx Family User's Guide (TI SLAU208Q)** — Chapter 6 (CPUXv2 ISA & cycle tables for `-X2`, e.g. MSP430F5529) and Chapter 25 (32-bit hardware multiplier `MPY32`, including result-ready timing checked by `--mpy-check`).
* **MSP430FR58xx, MSP430FR59xx, and MSP430FR6xx Family User's Guide (TI SLAU367P)** — Chapter 4 (CPUXv2 cycle tables, identical to SLAU208Q).

## Build

    gcc -O2 -o msp430sim msp430sim.c

## Usage

    msp430sim [-p] [-i] [-n] [-r] [-s] [-S] [-x|-X1|-X2|--classic]
              [--mpy=none|16|32] [--mpy-base=ADDR] [--mpy-check] prog.elf [cycle_limit]

### Quick Examples

```bash
# Classic MSP430F1611 (MPY16) benchmark with AVR-compatible cycle markers:
./msp430sim --classic --mpy=16 -r -s bench_f1611.elf

# MSP430F5529 (CPUXv2 + MPY32 at 0x04C0) with hardware-multiplier result-timing checks:
./msp430sim -X2 --mpy=32 --mpy-base=0x4C0 --mpy-check bench_f5529.elf

# Software-multiply (-mhwmult=none) with per-PC cycle profiling:
MSP_PROF=/tmp/msp.prof ./msp430sim --classic -n -p bench_sw.elf

# ISR stack/GIE safety check across a target PC range:
ISR_LO=0x4000 ISR_HI=0x8000 ISR_GIE=1 ./msp430sim -i bench_f5529.elf

# Run the full classic + CPUX verification suite (4,136 cycle checks + msp430-elf-run diffs):
./run_all_tests.sh
```

* `-p`: profiler. Also turned on when `MSP_PROF=<file>` is set (default
  file `msp_prof.txt`). It keeps a per-PC cycle histogram between a start
  marker and a stop marker. At each stop marker it appends lines of the form
  `<pc-hex> <cycles>` and then `END` to the file. This matches
  `avr_prof_sim`, except that PCs are **byte** addresses. With
  `MSP_PROF_ALL=1` it also profiles from reset and dumps at exit.
* `-i`: ISR-safety checker. Also turned on by `MSP_ISR=1`. Details below.
* `-n`: no hardware multiplier. 0x130-0x13F act as plain RAM. Use this for
  `-mhwmult=none` builds. Also `MSP_NOHWMULT=1`.
* `-r`: AVR-compatible marker output. The stop marker prints the bare cycle
  count (`%llu`, no newline) to stdout. By default it prints
  `@cycles <n>` to **stderr**, so that stdout stays byte-identical to
  msp430-elf-run.
* `-s`: statistics at exit (cycles, instructions, wall time, MIPS) on
  stderr. Also `MSP_STATS=1`.
* `-S`: turn off emulation of the TI CIO and GNU-sim syscalls.
* `-x`, `-X2`, `--cpux=2`: run as CPUX with CPUXv2 (SLAU208) timing. `-X1`,
  `--cpux=1`: CPUXv1 (SLAU144 chapter 4) timing. `--classic`: force the
  classic CPU. Without these options the CPU comes from the ELF (see
  [CPU selection](#cpu-selection)).
* `--mpy=none|16|32`, `--mpy-base=ADDR`, `--mpy-check`: hardware multiplier
  selection and MPY32 result-timing check, see [Hardware multipliers in CPUX
  mode](#hardware-multipliers-in-cpux-mode). `-n` is the same as
  `--mpy=none`.
* `cycle_limit`: the default is 5e9. When the limit is reached the
  simulator prints a message and exits with status 124.

Options can appear anywhere on the command line.

### Memory map and reset

* Flat 64 KB. Every address can be written (no flash protection, no wait
  states).
* ELF `PT_LOAD` segments are loaded at their physical (LMA) address. crt0
  copies `.data`.
* Execution starts at the address in the reset vector (0xFFFE), with all
  registers at 0 and SR = 0, as after a hardware reset. The 4-cycle reset
  sequence is not counted.
* Word accesses ignore address bit 0. PC and SP bit 0 are always 0.
  Writes to R3 are discarded.

### Test I/O ports

| Address | Write | Notes |
|---|---|---|
| 0x01F0 | cycle marker start (latch) | The profiler starts collecting. The ISR checker records GIE. |
| 0x01F1 | cycle marker stop: print cycles elapsed since the latch | Includes the whole stop instruction (`MOV.B #1,&0x01F1` = 4 cycles). Excludes the start instruction. The profiler dumps; the ISR checker compares GIE. |
| 0x01F2 | `putchar(byte)` to stdout | |
| 0x01FF | `exit(byte)` | |

On a real F1611, 0x01F0-0x01F6 are DMA channel 2 registers. DMA is not
simulated. msp430-elf-run treats these addresses as RAM, so test programs
that use them run unchanged in both simulators. micro-ecc's
`$S/msp430/test_msp.c` already uses 0x01F0/0x01F1 and works without changes.

### Program termination and printf

* The program also stops on `JMP $` (0x3FFF), which is the TI libgloss
  `_exit` for `-mmcu=` builds. The exit status is `R12 & 0xFF`, which is
  `main`'s return value; msp430-elf-run reports 0.
* It stops when CPUOFF is set, because no interrupt sources exist. The
  exit status is `R12 & 0xFF`.
* An illegal opcode stops the program with exit status 125. MSP430X
  opcodes (PUSHM, CALLA, extension words, ...) count as illegal.
* **TI CIO** (used by `printf` in `-mmcu=...` builds): when PC reaches the
  ELF symbol `C$$IO$$`, the simulator carries out the request in
  `__CIOBUF__`. It supports write, read (returns EOF) and close; anything
  else fails. msp430-elf-run does the same.
* **GNU sim syscalls** (`-msim` builds): a `CALL` to 0x0180+n performs
  syscall n. Arguments are in R12-R15 and the result goes to R12; the CALL
  itself is otherwise skipped. Supported: exit(1), write(5), read(4)→0,
  close(3)→0. Tested with `-msim -mcpu=msp430`. The default `-msim`
  build is MSP430X code and therefore illegal here.

### Hardware multiplier (MPY16, SLAU049 chapter 7)

| Address | Register | Behaviour |
|---|---|---|
| 0x130 | MPY | Writes OP1 and selects the mode. |
| 0x132 | MPYS | Writes OP1 and selects the mode. |
| 0x134 | MAC | Writes OP1 and selects the mode. |
| 0x136 | MACS | Writes OP1 and selects the mode. |
| 0x138 | OP2 | A write starts the operation. |
| 0x13A | RESLO | Read/write; a write presets the MAC accumulator. |
| 0x13C | RESHI | Read/write; a write presets the MAC accumulator. |
| 0x13E | SUMEXT | Read-only. |

* Reading any of the four OP1 addresses returns OP1.
* SUMEXT by mode:
  * MPY: 0.
  * MPYS: 0 or FFFFh (sign of the result).
  * MAC: carry out of the 32-bit add, 0 or 1.
  * MACS: 0 or FFFFh (sign of the 32-bit sum). MACS does not saturate.
* A byte write to OP1 or OP2 clears the upper byte (no sign extension). A
  byte write to RESLO or RESHI changes only that byte.
* The result is ready for the **next instruction** and costs no extra CPU
  cycles. SLAU049 says that if the very next instruction reads the result
  with @Rn or @Rn+, a NOP is needed first. **That restriction is not
  modelled.**
* With `-n` the multiplier is gone and the addresses are plain RAM.

### Enlarged-flash linking

    T=~/ti/msp430-gcc-9.3.1.11_linux64/bin/msp430-elf-
    I=~/ti/msp430-gcc-support-files/include
    ${T}gcc -mmcu=msp430f1611 -I$I -L$I -T $S/msp430/sim/f1611_bigflash.ld ... -o prog.elf

* `-L$I` is still needed because the script INCLUDEs
  `msp430f1611_symbols.ld`.
* The explicit `-T` replaces the `msp430f1611.ld` that the compiler driver
  would otherwise use.
* The resulting images also run under msp430-elf-run.

## ISR-safety checker

The checker assumes an interrupt can be accepted at any instruction boundary
where GIE is set. It also counts the boundary right after the one where GIE
was set, because the instruction after DINT can still be interrupted. Each
interrupt is assumed to clobber the `ISR_DEPTH` bytes (default 64) below SP.
It reports:

* `RDVIOL pc addr sp`: a data read of a byte that has been below SP at an
  interruptible boundary since it was last written.
* `ISRVIOL pc addr sp`: a store into `[SP-ISR_DEPTH, SP)` while GIE=1,
  reported per byte. Addresses below 0x200 are ignored.
* `GIEVIOL pc`: GIE at a stop marker is different from GIE at the matching
  start marker.

At exit it prints a summary that includes the longest GIE-off stretch in the
checked range, in cycles. Only PCs in `[ISR_LO, ISR_HI)` (byte addresses)
are checked.

Environment variables:

* `ISR_LO`, `ISR_HI`: the checked PC range.
* `ISR_DEPTH`: bytes clobbered below SP (default 64).
* `ISR_GIE=1`: start with GIE=1, so that code that never enables interrupts
  is still checked.
* `TRACE=file`: in range, writes `pc sp r12 r13 r14 r15` per instruction
  plus `M R/W addr` per access.

Non-atomic SP writes, an AVR concern, cannot occur on the MSP430.

## Validation results

### Cycle tables: `cycle_test.py`

* 1390 timed cases, 0 mismatches. The cases cover:
  * all 12 format-I opcodes × .W/.B × 7 source modes plus the 6
    constant-generator constants × 4 non-PC destination modes;
  * every source mode with a PC destination;
  * RRA/RRC/SWPB/SXT/PUSH/CALL × all modes;
  * PUSH/CALL with SP-relative operands;
  * RETI, all jumps taken and not taken, about 28 emulated instructions.
* gas never encodes `PUSH #4`/`PUSH #8` with the constant generator
  (a workaround for the CPU4 erratum). They assemble as `#N` with an
  extension word and take 4 cycles. The test also includes hand-encoded
  constant-generator forms (0x1222/0x1232), which take 3 cycles.

### Semantics: `sim_test.S`

PASS. With `-n`, the multiplier checks fail, as they should.

### ISR checker: `isr_test.S`

The checker reports exactly the expected 2 ISRVIOL, 6 RDVIOL and 1 GIEVIOL.

Running micro-ecc `-mhwmult=16bit` with `ISR_GIE=1 -i` gives no violations.
The longest GIE-off stretch is 42 cycles, in libgcc's hardware-multiply
helpers.

### Random differential test: `rand_diff.py`

* 200 programs × 300 random instructions, plus 100 × 25 and 60 × 3: all
  identical. The comparison covers R4-R15, C/Z/N and a 1 KB buffer.
* What the random streams exclude, all because msp430-elf-run is wrong
  there (msp430sim follows SLAU049, and `sim_test.S` checks these cases
  instead):
  * the V flag;
  * SXT's C flag;
  * symbolic addressing mode;
  * `OP @Rn+, X(Rn)` with the same register;
  * DADD with non-BCD operands, which SLAU049 leaves undefined.

### C and micro-ecc differential: `c_diff.sh`

`ctest.c` at -O0/-O1/-O2/-Os × `-mhwmult=16bit`/`none`, plus a
bigflash-linked build: stdout identical in all 9 runs. msp430sim takes about
0.03 s per run; msp430-elf-run takes about 0.25 s.

micro-ecc `test_msp.c` (secp160r1 only, `uECC_OPTIMIZATION_LEVEL=1`,
`uECC_WORD_SIZE=4`, `ITERS=1`): both simulators print `ALL OK` (see the
table below).

### micro-ecc cycle counts (msp430sim, secp160r1, L1, word size 4)

| Build | ECDH shared secret | sign | verify | whole run | msp430sim wall | msp430-elf-run wall |
|---|---|---|---|---|---|---|
| `-Os -mhwmult=16bit` | 92,238,144 | 94,168,836 | 108,184,195 | 680.6 M cycles | 2.88 s | 29.7 s |
| `-Os -mhwmult=none` | 186,292,460 | 190,573,978 | 218,001,376 | 1373.5 M cycles | 6.79 s | 67.1 s |
| `-O2 -mhwmult=16bit` | 88,800,168 | 90,699,837 | 104,240,566 | 655.4 M cycles | 2.88 s | 28.9 s |
| `-O2 -mhwmult=none` | 183,030,293 | 187,217,368 | 214,138,935 | 1349.3 M cycles | 6.77 s | 66.1 s |

The `-mhwmult=16bit` image really uses the multiplier: run with `-n`, it
never finishes.

The all-curves `-Os` build (38.5 KB of text) fits even the normal F1611
flash. The all-curves `-O2` build overflows `f1611_bigflash.ld` by 568
bytes. It also needs more than the default 5e9-cycle limit, so pass a
larger `cycle_limit`.

### Speed

145-156 M simulated instructions/s on micro-ecc, at about 1.6 cycles per
instruction. That is roughly 10× faster than msp430-elf-run.

## Timing and semantic doubts (what was chosen)

1. **Constant-generator operands are timed as `Rn`.** This covers #0, #1,
   #2, #-1, #4 and #8. They are register reads with no extension word.
   Examples:
   * `INC 2(R5)` takes 4 cycles.
   * `CLR R5` takes 1 cycle.
   * CG-encoded `PUSH #4` takes 3 cycles.
2. **Table 3-15, PC destination.** Taken literally from the table:

   | Source | → Rm | → PC |
   |---|---|---|
   | Rn | 1 | 2 |
   | @Rn | 2 | 2 |
   | @Rn+ | 2 | 3 |
   | #N | 2 | 3 |
   | x(Rn) | 3 | 3 |

   Only Rn, @Rn+ and #N get the extra cycle; @Rn and x(Rn) do not. Every
   format-I opcode with a register-mode R0 destination uses the PC column,
   including CMP and BIT, which do not actually write PC.
3. **Format-II `#N` for RRA/RRC/SWPB/SXT.** The table marks it n/a. It is
   timed like @Rn+ (3 cycles) and writes back to the extension word.
4. **MOV/BIT/CMP to memory** cost the same as the other opcodes. The
   MSP430X reductions do not apply to the classic CPU.
5. **@PC (As=10 with R0)** is timed as @Rn. It reads the word after the
   opcode.
6. **Interrupt accept (6) and reset (4) are not modelled**, because there
   are no interrupt sources. RETI is 5.
7. **PUSH evaluates its operand after decrementing SP.** So `PUSH SP` pushes
   SP-2 (this matches SLAU049 Fig. 3-5), and `PUSH X(SP)` and `PUSH @SP`
   are relative to the new SP. **CALL** evaluates its operand with the old
   SP. Both match msp430-elf-run; this was not verified on hardware. GCC
   never emits SP-relative PUSH or CALL.
8. **R0 used as a source register** reads the address of the next
   instruction (instruction address + length). This matches msp430-elf-run.
   Hardware might read instruction + 2 when a destination extension word
   follows (e.g. `MOV PC,2(R5)`).
9. **Hardware multiplier** results are available immediately, including
   for @Rn reads by the very next instruction (SLAU049 asks for a NOP
   there). Byte writes to OP1/OP2 zero-extend.
10. **DADD** clears V (SLAU049 says "undefined"). For each nibble, a digit
    sum of 10 or more gives (sum - 10) mod 16 and carries 1.
11. **RRC** resets V. Some SLAU049 revisions say "set if dst positive and
    C set"; the later guides and msp430-elf-run reset it.
12. **SXT** sets C = not Z (SLAU049). msp430-elf-run leaves C clear.
13. When a flag-setting instruction writes SR, the written result replaces
    the flags it computed. All 16 bits written to SR are kept.

### msp430-elf-run limitations found (for reference)

* The symbolic mode reads 0.
* V is kept in SR bit 7, and SUB/SUBC never set it.
* SXT does not set C.
* MAC ignores the existing RESHI:RESLO left by MPY/MPYS, and SUMEXT has no
  carry.
* RESHI writes and OP1/OP2 reads are unimplemented.
* `OP @Rn+, X(Rn)` reads the destination before the register increment
  but writes it after.

## CPUX (MSP430X) mode

### CPU selection

* The ELF decides: `.MSP430.attributes` `Tag_ISA` = MSP430X (2), or, without
  attributes, `e_flags` machine 45 (MSP430X), selects CPUX with **CPUXv2**
  timing. Everything else (`Tag_ISA` = MSP430, e.g. `-mmcu=msp430f1611`)
  runs on the unchanged classic core. `Tag_Code_Model`/`Tag_Data_Model`
  (small/large) are parsed but not needed: the CPU handles both.
* `-x`/`-X2` force CPUX (v2 timing), `-X1` CPUXv1 timing (use it for F2xx/F4xx
  X devices such as MSP430F2618/F47197), `--classic` forces the classic core.

### Memory map, loader, ports

* 1 MB, flat, all writable, no wait states (FRAM wait states are not
  modelled: CPU cycles are counted). `PT_LOAD` segments are loaded at their
  LMA anywhere below 1 MB (code and data above 64 KB are fine).
* Execution starts at the 16-bit reset vector at 0xFFFE, all registers 0.
* Words ignore address bit 0; 20-bit memory operands are two words (low at
  `a`, bits 19:16 in bits 3:0 of `a+2`; written with bits 15:4 = 0; read
  ignoring bits 15:4).
* Test ports unchanged: 0x01F0 start, 0x01F1 stop, 0x01F2 putchar,
  0x01FF exit. 0x01F0-0x01FF are unused on the MSP430F5529 and the
  MSP430FR5994 (their 0x0100-0x01FF peripherals end at 0x01E7 / 0x01B1;
  checked against `msp430f5529_symbols.ld`/`msp430fr5994_symbols.ld`), so
  no port-base option was needed. micro-ecc `test_msp.c` runs unchanged.
* Termination: `JMP $`, `BRA #$` (`MOVA #$,PC`: the large-model `_exit`),
  writes to 0x01FF, CPUOFF, the GNU-sim `exit` syscall, an illegal or
  unsupported instruction (status 125, message with both words).
* printf: TI CIO (`C$$IO$$`, `__CIOBUF__` anywhere in 1 MB) and GNU-sim
  syscalls via `CALL #0x18x` **or `CALLA #0x18x`** (pointer arguments are 20
  bits). Checked with `-mmcu=` builds (small/large) and `-msim` / `-msim
  -mlarge` builds.
* Profiler (PCs up to 0xFFFFE), ISR checker (1 MB shadow map, 20-bit SP, the
  default PC range is the whole 1 MB in CPUX mode), cycle limit, `-r`, `-s`:
  as in classic mode. PUSHM/CALLA update SP before each store, so the ISR
  checker sees every 20-bit push correctly.

### Linker scripts for big CPUX images

Generated by `python3 gen_ld.py`; all INCLUDE `<mcu>_symbols.ld` (link with
`-L<support>/include -T <script>`):

| Script | Map |
|---|---|
| `f5529_big.ld` | F5529: RAM 0x2400-0x43FF, lower flash 0x4400-0xFF7F, upper flash 0x10000-0x7FFFF, upper RAM-like region 0x80000+ for `.upper.data/.upper.bss/.hidata`. Code in lower flash (small and large model). |
| `f5529_big_low.ld` | as above with RAM = USB RAM + RAM 0x1C00-0x2BFF and lower flash 0x2C00-0xFF7F (53 KB, for big small-model images). |
| `f5529_big_hicode.ld` | large model: `.text`/`.rodata` at 0x10000+ (crt0 `.lowtext`, vectors and `.lower.*` stay low). |
| `fr5994_big.ld` | FR5994: SRAM 0x1C00-0x3BFF, lower FRAM 0x4000-0xFF7F, upper FRAM to 1 MB. |
| `fr5994_big_hi.ld` | large model: code in upper FRAM, `.upper.data`/`.upper.bss`/`.hidata` (test buffers, `__attribute__((upper))` file-scope objects) at 0x80000+. |
| `fr5994_big_histack.ld` | as `fr5994_big_hi.ld`, stack at 0xFFF00 (20-bit SP for all pushes/calls). |

The all-curves micro-ecc `test_msp.c` (L1, default word size) is 20.9 KB
(-Os) / 26.2 KB (-O2) small model and 23.0 / 28.9 KB large model: it fits
all of them. The all-curves -O2 -mlarge build with code above 64 KB
(`f5529_big_hicode.ld`) prints ALL OK (2.18 G cycles).

Note: GCC ignores the `upper` attribute on function-scope statics; use
file-scope objects.

### Hardware multipliers in CPUX mode

| CPU | default | override |
|---|---|---|
| classic | MPY16 at 0x130 (unchanged) | `--mpy=none`/`-n`; `--mpy=32` = F4xx MPY32 at 0x130 (MPY_TYPE 4) |
| CPUXv1 (`-X1`) | MPY16 at 0x130 | `--mpy=32 [--mpy-base=0x130]` for F47xx (MPY_TYPE 4) |
| CPUXv2 | MPY32 at 0x4C0 | `--mpy=16`, `--mpy=none`, `--mpy-base=` |

MPY32 (SLAU208 chapter 25), all registers at base+offset of Table 25-7
(MPY..MACS, OP2, RESLO, RESHI, SUMEXT, MPY32L/H, MPYS32L/H, MAC32L/H,
MACS32L/H, OP2L/H, RES0-RES3, MPY32CTL0):

* OP1 low registers select the mode and a 16-bit OP1; a following OP1 high
  write makes it 32 bits (MPYOP1_32). OP2 starts a 16-bit-OP2 operation,
  OP2L starts a 32-bit one and OP2H completes it (OP2H without OP2L is
  ignored). Byte writes to OP1/OP2 (low or 24-bit high byte) sign-extend in
  signed modes and zero-extend in unsigned modes; byte writes to the odd
  byte merge. Reading OP1/OP2 registers returns the operands.
* 16×16 uses the 32-bit result (RES1:RES0) as accumulator, otherwise the
  64-bit result. SUMEXT and MPYC per Table 25-4: MPY 0/0; MPYS sign/sign;
  MAC carry/carry of the unsigned accumulation; MACS sign/MPYC = bit 33 (or
  65) of the exact signed sum (the bit that, compared with the sign, flags
  overflow, as 25.2.2.1 and the saturation flow chart require).
* MPYFRAC: result reads are the stored result shifted left by one; SUMEXT
  then holds the sign-extended bits 33:32 (65:64). MPYSAT: reads are
  saturated per Figure 25-4 (32-bit for 16×16, 64-bit otherwise, with the
  fractional rules), MAC/MACS start from the saturated accumulator. The
  stored registers are never modified by FRAC/SAT. The three worked
  examples of SLAU208 25.2.4.2/25.2.5 are reproduced exactly by
  `mpy32_test.c`.
* MPY32CTL0: MPYC, MPYFRAC, MPYSAT, MPYMx, MPYOP1_32, MPYOP2_32,
  MPYDLYWRTEN, MPYDLY32 read/write (mode/width bits are also set by the
  register writes; bit 1 and 15:10 read 0).
* Timing: results are available immediately (no CPU stall). With
  `--mpy-check` the simulator tracks Table 25-1/25-5/25-6 (result ready
  3/5/6/7/8/10/11 cycles after the instruction that wrote OP2/OP2L/OP2H,
  worst of the OP2L and OP2H entries) and warns (`MPYCHK`) when a RES/SUMEXT
  read happens before its result is ready, or when an operand/result is
  written while an operation is incomplete (unless MPYDLYWRTEN). The read
  position inside the reading instruction is estimated from its words
  (opcode, extension, index fetches): this reproduces the guide's rules
  (absolute read in the next instruction is fine for 16×16, `@Rn` needs a
  NOP, 32-bit results can be read by successive instructions). MPYDLYWRTEN
  does not stall the CPU in the simulator. RES2/RES3 after a 16×16
  operation are not specified by SLAU208; the simulator stores the
  SUMEXT-extended value (0, 1 or FFFF FFFF).
* MPY16 in CPUX mode has the classic semantics (SLAU049 chapter 7, byte
  writes zero-extend). `--mpy-check` with MPY16 applies only the rule that
  SLAU049 7.2 / SLAU144 11.2 specify: RESLO/RESHI/SUMEXT are ready 3 cycles
  after the OP2 write (readable by the next instruction except with
  `@Rn`/`@Rn+`, which needs a NOP); there is no RES2/RES3 and no
  "write before the result is complete" check (that rule is MPY32-only,
  SLAU208 25.2.1). `mpychk16_test.S` checks this. `--mpy-check` works in CPUX
  mode only (the classic core has no read hook).

### CPUX semantics implemented (SLAU208 chapter 6)

* 20-bit registers; byte writes clear 19:8, word writes 19:16 (also PC, SP,
  incl. `MOV.W #x,PC` and `RET`); SXT/SXTX register mode extends bit 7 into
  19:8; SWPB clears 19:16, SWPBX.A keeps them; SR is 16 bits.
* MSP430 instructions: indexed `x(Rn)` with Rn < 64 KB wraps at 64 KB, with
  Rn ≥ 64 KB is a 20-bit add of the sign-extended index (same for symbolic
  mode based on the PC); `&abs` is 16 bits; `@Rn`/`@Rn+` use 20-bit
  addresses with 20-bit increments. CALL evaluates a 16-bit target, pushes
  PC.15:0 and clears PC.19:16; RETI restores SR.11:0 and PC.19:16 from the
  first word.
* Extended instructions: all 12 format I and RRCX/RRAX/RRUX/SWPBX/SXTX/PUSHX
  (POPX = MOVX @SP+) in .B/.W/.A with all addressing modes, 20-bit
  immediates/indices/absolute addresses, 20-bit wraparound; register-mode
  extension word with RPT #n / RPT Rn (Rn.3:0 + 1) and ZC (C used as 0 in
  each repetition; flags from the last one).
* Address instructions MOVA (all 9 forms), CMPA/ADDA/SUBA (Rn/#imm20),
  BRA/RETA/CLRA/TSTA/INCDA/DECDA (emulated), CALLA (Rn, x(Rn), @Rn, @Rn+,
  &abs20, EDE (20-bit x(PC)), #imm20), PUSHM/POPM .W/.A (n = 1..16;
  POPM.W clears 19:16), RRCM/RRAM/RLAM/RRUM .W/.A (n = 1..4).

### CPUX timing choices and ambiguities

1. Tables used literally (see the header of `msp430x.inc` and
   `cycle_test_x.py`); SLAU367 (FR5xx/6xx) has the same tables as SLAU208.
   In SLAU208 Table 6-10 the footnote "MOV, BIT and CMP one fewer" applies to
   every memory destination (the superscripts are attached to all of them);
   Table 6-18 footnote (4) (MOV/ADD/SUB −1) applies to the PC destination
   rows of the #N, x(Rn), EDE and &EDE sources only.
2. Differences CPUXv1 (SLAU144) vs CPUXv2 (SLAU208), all modelled: format I
   PC destinations (v1: Rn 2, @Rn/@Rn+/#N/x 3), CALL (v1 3/4/4/4/4/4/4),
   PUSH/CALL X(SP) = 5 in v1, RETI 3 vs 5 (RET = 3 vs 4), X format I PC
   destinations, PUSHX.A #N (6 vs 5), CALLA (v1 4/5/5/4/6/6/6), MOVA/BRA to
   PC (v1 2/3/3/3/4), CMPA/ADDA/SUBA Rn→PC (2 vs 3). Interrupt accept (6/5)
   and reset are not modelled (no interrupt sources).
3. Constant-generator sources count as Rn (as in the classic core), also in
   X instructions (e.g. `INCX.A R5` = 2, `CLRX.W &EDE` = 4).
4. `#N` for RRA/RRC/SWPB/SXT (and RRAX/...) is "n/a": timed like `@Rn+`,
   writes back to the immediate word.
5. SWPBX, SXTX and RRUX are not in Table 6-17: timed like RRAX/RRCX of the
   same size and mode (RRUX = RRCX with ZC).
6. Repetition: register-register format I and RRCX/RRAX/RRUX/SWPBX/SXTX
   cost base + n − 1 (= n + 1 / 1 + n of the tables); RPT on PUSHX is
   refused as unsupported (exit 125) rather than guessed.
7. CALLA: Table 6-17 literally (EDE = 7, X(Rn) = 5 (+1 for SP), &EDE 7 in
   v2). The 16-bit-index form `CALLA z16(PC)` (0x1350) is timed as EDE.
8. `MOVA EDE` (z16(PC)) is timed as x(Rn).
9. `CLRA Rn` is encoded by gas as `MOVX.A #0,Rn` (CLRX.A): 2 cycles, not the
   1 cycle of `MOV #0,Rn` that Table 6-15 suggests.
10. PUSH/PUSHX evaluate the operand after decrementing SP (as the classic
    core); the X(SP) "+1" footnote is applied.
11. PUSHM pushing SP pushes the value before the instruction; POPM into SP
    discards the popped value. RLAM sets V = 0 (SLAU208: undefined).
12. Format II X operands take bits 19:16 from extension bits 10:7, as GNU as
    encodes them (SLAU208 Figure 6-31 draws them in bits 3:0).
13. Symbolic X(PC) with an extension word, `CALLA x(PC)`, `MOVA z16(PC)`:
    the index is relative to the index word, as SLAU208 6.4.3 shows (and as
    objdump and msp430-elf-run compute it). **GNU as/ld compute 20-bit
    symbolic offsets relative to the first word of the instruction**
    (MOVX symbolic: 4 bytes short for a source, 4/6 for a destination;
    CALLA x(PC): 2 bytes). GCC-generated code does not use these modes (no
    such instruction in any of the C/micro-ecc images), so this only matters
    for hand-written assembly. `sim_test_x.S` checks the UG semantics with
    hand-encoded instructions.

### GNU tool problems found (MSP430X)

* gas: `POPX.A &abs20` puts abs.19:16 into the *source* field of the
  extension word (0x1C00 for `&0x80100`; objdump decodes it as `&0x0100`),
  while `MOVX.A @SP+,&0x80100` is correct (0x1808).
* gas/ld: 20-bit symbolic offsets (item 13 above).
* ld relaxes `MOV #label,PC` into `JMP` (cycle tests use `.word 0x4030,label`).

### msp430-elf-run (GDB sim, gcc 9.3.1.11 toolchain) 430X bugs

Found with `rand_diff_x.py`/`snip_x.py`/`bisect_x.py`; each one is excluded
from (or masked in) the random test via `EXCLUDE` in `rand_diff_x.py`:

* PUSHX.B / POPX.B move SP by 1 instead of 2 (SP becomes odd).
* SXT / SXTX.W in register mode do not extend the sign into bits 19:16.
* SWPBX.A clears bits 19:16 (register and memory); SLAU208: unchanged.
* `MOVA z16(PC),Rn` (and classic symbolic mode) read 0.
* Large-model `_exit` (`BRA #$`) is not recognised: the run never ends
  (the C tests exit through the `CALLA #0x181` syscall; `uecc_x.sh` stops
  msp430-elf-run after DONE).
* MPY32 at 0x4C0 is only partly modelled (no OP1 read-back, no MPY32CTL0,
  `RESLO` writes ignored) and a byte write aborts the simulator
  (`put_op: Assertion 'opc->size == 16' failed`); simple 32×32 / 16×16
  sequences (libgcc `-mhwmult=f5series`) work.
* Inherited from the classic core: V flag (bit 7, never set by SUB/SUBC),
  SXT/SXTX do not set C.

### CPUX validation results

| Test | Result |
|---|---|
| `cycle_test_x.py` | 2746 cases × (CPUXv2, CPUXv1), 0 mismatches. Covers MSP430 format I (12 ops × .W/.B × 7 src × 4 dst + CG), PC destinations, format II incl. X(SP), CALL, RETI, jumps; X format I (12 ops × .B/.W/.A × 7 src × 4 dst + CG, PC destinations with MOV/CMP/ADD), RPT #n/Rn, RRUX; RRAX/RRCX/SWPBX/SXTX × sizes × modes, PUSHX × sizes × 7 modes + X(SP), POPX, CALLA × 7 modes + X(SP), PUSHM/POPM .W/.A, RRxM, all MOVA forms, BRA, RETA, CMPA/ADDA/SUBA incl. PC. |
| `sim_test_x.S` | PASS (CPUXv2, CPUXv1 and ISR mode); 87 checks (76 from lower-memory code, 11 from code above 64 KB). |
| `isr_test_x.S` | exactly 6 RDVIOL, 6 ISRVIOL, 1 GIEVIOL as expected; micro-ecc large/f5series with `ISR_GIE=1 -i`: no violations. |
| `mpy32_test.c` | MPY32 ALL OK, 3880 checks. `mpychk_test.S`: exactly the 2 expected early reads. |
| `rand_diff_x.py` | 100 programs × 200 instructions with code in lower memory and 100 × 200 with code above 64 KB: 0 differences (after the exclusions above). |
| `c_diff_x.sh` | 21 C builds, stdout identical to msp430-elf-run: F5529 small/large × -O0/-O2/-Os × f5series/none, large with code above 64 KB, small with `f5529_big.ld`, direct MPY32 access, FR5994 -mlarge with data above 64 KB (-O1/-O2/-Os) and with the stack at 0xFFF00, FR5994 small, F2618 (CPUXv1, `-X1`, MPY16). |
| `regress_classic.sh` | 218 classic runs (all classic test ELFs, incl. micro-ecc, ISR and profiler modes): byte-identical stdout/stderr and exit codes vs `orig/msp430sim.c`. `run_all_tests.sh` classic part unchanged and passing. |

### micro-ecc on the MSP430F5529 (CPUXv2, secp160r1, L1, default word size = 2, ITERS=1, -Os)

| Build | ECDH | sign | verify | whole run | MIPS |
|---|---|---|---|---|---|
| small, `-mhwmult=f5series` | 24,970,707 | 25,616,371 | 29,076,047 | 183.2 M | 146 |
| small, `-mhwmult=none` | 125,768,001 | 128,686,334 | 146,668,702 | 922.5 M | 175 |
| large, `-mhwmult=f5series` | 28,382,609 | 29,091,145 | 33,011,957 | 208.1 M | 144 |
| large, `-mhwmult=none` | 134,772,739 | 137,883,270 | 157,133,314 | 988.4 M | 174 |

All four print ALL OK in both simulators with identical stdout; `--mpy-check`
reports no early MPY32 reads in libgcc's f5series helpers. Extra: -O2
small/f5series 20.0 M / 20.5 M / 23.2 M, -O2 large 24.3 M / 24.8 M / 28.1 M;
large with code above 64 KB gives exactly the same counts as code below.

### CPUX speed

137-175 M simulated instructions/s on micro-ecc (≈2 cycles/instruction),
the same order as the classic core.
