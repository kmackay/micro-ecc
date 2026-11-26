# pic18sim

A fast, cycle-accurate instruction-set simulator for the PIC18 CPU. It's used to test and
benchmark micro-ecc built with Microchip XC8. It runs XC8 `.hex` files directly, is checked
against MPLAB X's simulator (`mdb`) for identical results and instruction-cycle counts, and runs at
about 200 M simulated instructions per second, roughly 70× faster than `mdb`.

## Files

| File | Purpose |
|---|---|
| `pic18sim.c` | The simulator (one C file). |
| `gen_devices.py` → `pic18_devices.h` | Device table generated from the MPLAB device packs (`~/microchip/packs/*/edc/PIC18*.PIC`): instruction-set variant, flash size, bank count, hardware stack depth, access-bank split, GPR and SFR ranges, and the addresses of the core SFRs. All 509 PIC18 devices in the packs are included. |
| `build.sh` | Builds `pic18sim` (and regenerates the device table / directed tests if needed). |
| `validate.py` | Builds all validation programs for all devices with XC8, runs them in pic18sim and compares them with the stored `mdb` results in `mdb_ref.txt`. `--mdb` reruns `mdb` for missing references. |
| `mdb_ref.txt` | `mdb` reference results (result, expected, hash, cycles) per program and device. |
| `mdb_run.sh` | Runs one ELF in `mdb` until `done()` and prints `result= expected= hash= cycles=`. |
| `build_test.sh` | Builds one test program with XC8 (manual use). |
| `mdb_dump.sh`, `dumpcmp.sh` | Debugging helpers: dump a RAM region from `mdb` (`x /rNxb`) and diff it against pic18sim (used with the `tests/dir_*.map` files, which map each log offset to its test case). |
| `gen_dirtest.py` → `tests/dir_*.S` | Generator for the directed instruction tests. |
| `tests/` | Validation programs (see [Validation](#validation)). |

## Processor Documentation References

The instruction set, `STATUS` flag definitions, memory banking, indirect addressing (`INDF`/`POSTINC`/`POSTDEC`/`PREINC`/`PLUSW`), hardware stack, and instruction-cycle timings implement:
* **PIC18F27/47/57Q84 Data Sheet (Microchip DS40002213)** — `cpu_pic18f_v6` core (6-bit `BSR`, 14-bit `FSR`, 16 KB data space, 127-level hardware stack, `MOVFFL`, `ADDFSR`/`SUBFSR`/`CALLW`, instruction set summary & cycle counts).
* **PIC18(L)F26/27/45/46/47/55/56/57K42 Data Sheet (Microchip DS40001919)** — `cpu_pic18f_v6` core with SFRs at `0x3800-0x3FFF` and read-only `TO`/`PD` `STATUS` bits.
* **PIC18(L)F2X/4XK22 Data Sheet (Microchip DS40001412)** — classic 12-bit data space ("egg") PIC18 core (4-bit `BSR`, 12-bit `FSR`, 31-level hardware stack).
* **PICmicro® 18C/18F MCU Family Reference Manual (Microchip DS39500A)** — Section 31 (*Instruction Set*) for base instruction semantics, flag equations, and cycle counts.
* Device memory maps, access-bank splits, and SFR addresses are extracted automatically by `gen_devices.py` from the Microchip MPLAB X device packs (`~/microchip/packs/*/edc/PIC18*.PIC`).

## Build

    ./build.sh            # or: gcc -O2 -o pic18sim pic18sim.c

## Usage

    pic18sim [-d DEVICE] [--sym FILE] [--mark SYM]... [--done SYM] [--check-from SYM]
             [--mdb-compat] [--print SYM[:N]]... [--dump SYM|ADDR:N]... [-l CYCLES] [-s] [-t N]
             prog.hex

### Examples

```bash
# Run an XC8 build with datasheet timing and print speed statistics:
./pic18sim -d PIC18F57Q84 -s prog.hex

# Match MPLAB X v6.35 mdb timing/quirks and read a 32-bit hash variable at exit:
./pic18sim --mdb-compat -d PIC18F47K42 --print _hash:4 prog.hex

# Measure cycles between two marker symbols:
./pic18sim -d PIC18F57Q84 --mark _mark_a --mark _mark_b --done _done prog.hex

# Trace the first 50 instructions to stderr for debugging:
./pic18sim -d PIC18F46K22 -t 50 prog.hex
```

* `prog.hex`: the XC8 Intel HEX file. `prog.elf` or `prog` also work; the simulator always loads
  `prog.hex` and the symbol file `prog.sym` (override with `--sym`).
* `-d DEVICE`: the device, for example `PIC18F57Q84`, `18F47K42` or `PIC18F46K22`. The default
  is PIC18F57Q84. Any PIC18 in the device packs can be used.
* `--mark SYM` (repeatable): prints `@SYM <cycles>` to stdout every time execution reaches the
  address of `SYM` (from the `.sym` file, e.g. `_uECC_sign`). The cycle count is the number of
  cycles executed before the instruction at `SYM`.
* `--done SYM`: the stop symbol. The default is `_done`.
* `--check-from SYM`: where the uninitialised-RAM check starts. The default is `_main` (see
  [Checks](#checks)).
* `--mdb-compat`: reproduces where MPLAB X v6.35's simulator differs from the datasheets. See
  [Differences from MPLAB's simulator](#differences-from-mplabs-simulator). The validation runs
  with this option.
* `--print SYM[:N]`: prints the N-byte little-endian value of a data symbol at exit, for example
  `--print _hash:4` prints `hash=...`.
* `--dump SYM|ADDR:N`: hex dump of N data bytes at exit.
* `-l CYCLES`: cycle limit. The default is 20e9.
* `-s`: statistics on stderr (instructions, cycles, wall time, M instructions/s).
* `-t N`: trace the first N instructions to stderr (cycle, PC, opcode, W, STATUS, BSR, FSRs,
  stack pointer).

At exit it prints `result=<_result> expected=<_expected> cycles=<N>` to stdout (`?` for a
missing symbol). Test programs define `volatile uint8_t result` (and optionally `expected`) and
a `noinline` function `done()`, like the `mdb` wrapper `../run_mdb.sh` expects.

Exit status:

| Status | Meaning |
|---|---|
| 0 | `done` was reached and there were no warnings. |
| 1 | Error: illegal instruction, hardware stack overflow or underflow, execution of unprogrammed flash or outside flash (including a computed jump or return there), `SLEEP` or `RESET`. |
| 2 | `done` was reached, but there were warnings: reads of never-written RAM (`RDVIOL`), accesses of unimplemented data memory (`UNIMPL`), or ignored table writes. |
| 124 | The cycle limit was reached. |

## Model

* **Reset state:** execution starts at address 0. W, STATUS, BSR, the FSRs, the return stack and
  all of RAM and the SFRs are 0. Peripheral SFRs are plain storage (no peripherals, no
  interrupts, no watchdog). This matches what XC8 programs need. `mdb` gives the same results
  and cycle counts on all the validation programs.
* **Data memory** comes from the device table: GPR ranges, SFR ranges and unimplemented gaps;
  4 KB (12-bit FSRs, 4-bit BSR) or 16 KB (14-bit FSRs, 6-bit BSR, the K42/Q83/Q84/Q43
  `cpu_pic18f_v6` parts). The access bank uses the device's split: 0x00-0x5F (0x7F on the
  older "pic18" parts) maps to the access GPRs, and the rest maps to the access SFRs. On the Q84
  these are 0x500-0x55F and 0x460-0x4FF.
* **Instruction set:** the full base PIC18 set. On `cpu_pic18f_v6` parts it also has `MOVFFL`,
  14-bit `LFSR`, 6-bit `MOVLB`, and `ADDFSR`, `SUBFSR` and `CALLW`. On these parts XC8 treats
  the last three as standard instructions and emits `SUBFSR` for reentrant functions, and
  `mdb` executes them with XINST off. The other extended-instruction-set encodings (`ADDULNK`,
  `SUBULNK`, `MOVSF`, `MOVSS`, `MOVSFL`, `PUSHL`, and `ADDFSR`/`SUBFSR`/`CALLW` on the older
  parts) are illegal. Indexed literal-offset addressing isn't modelled, because XC8 requires
  XINST off.
* **Cycles:** 1 for most instructions. 2 for `MOVFF`, `LFSR`, `CALL`, `RCALL`, `GOTO`, `BRA`,
  `RETURN`, `RETFIE`, `RETLW`, `CALLW`, `TBLRD`, `TBLWT`, taken conditional branches, and any
  instruction that writes PCL (1 with `--mdb-compat`). 3 for `MOVFFL`. A skip costs 1 plus the number of words skipped:
  2 over a 1-word instruction, 3 over `MOVFF`/`CALL`/`GOTO`/`LFSR`, and 4 over `MOVFFL`.
* **STATUS:** exact C, DC, Z, OV and N for all instructions. Subtraction is `a + ~b + carry`, so
  C and DC mean "no borrow". If STATUS is the destination of an instruction that changes any
  flag, the result isn't written and only the instruction's flag updates happen (so `CLRF STATUS`
  only sets Z), as the datasheets describe and `mdb` does. Writable and read-only bits come from
  the edc: bits 6:5 are writable on the Q84, and read-only TO/PD (reading 1) on the K42.
* **Indirect addressing:** INDF/POSTINC/POSTDEC/PREINC/PLUSW for all three FSRs, with these
  rules (all checked against `mdb` by the directed tests):
  * Indirect access through an FSR that points at an indirect register reads 0, writes do
    nothing, and the outer FSR is still modified.
  * The pre/post modification happens once per instruction, before the access. This holds for
    read-modify-write instructions too, and when the target is the FSR itself: `addwf
    POSTINC0,f` with FSR0 pointing at FSR0L reads the incremented FSR0L, adds W and writes it.
    `mdb` does this. The datasheet says an indirect write to an FSR register skips the increment,
    but XC8 never does this.
  * `MOVFF`/`MOVFFL` resolve the source first, then the destination.
* **PCL:** reading PCL loads PCLATH/PCLATU from the PC, which is the address of the instruction
  + 2. This holds even for a 2- or 3-word `MOVFF`/`MOVFFL PCL,x`, as in `mdb`. Writing PCL jumps
  to PCLATU:PCLATH:value, which costs 1 extra cycle (none with `--mdb-compat`).
* **Stack:** the hardware return stack has the device's depth (31, or 127 on the Q83/Q84/Q43).
  It supports `PUSH`, `POP`, STKPTR and TOSU/TOSH/TOSL reads and writes (XC8 calls function
  pointers via `PUSH` and TOS writes), plus the fast register stack (`CALL ...,1` /
  `RETURN 1` / `RETFIE 1`). Overflow and underflow stop the simulation with an error.
* **Table reads:** `TBLRD*`, `*+`, `*-` and `+*` with a 22-bit TBLPTR. They read flash
  (unprogrammed bytes read 0xFF) and the HEX file's ID/config bytes. `TBLWT` updates TBLPTR, but
  the write itself is ignored with a warning.
* **Speed:** every flash word is predecoded once into a compact table (opcode, resolved
  access-bank address, bank mask, literal, branch target, skip length), which a single `switch`
  interprets. Data accesses check a per-address attribute byte, and only special registers,
  indirect registers, never-written RAM and unimplemented memory take the slow path.
  Breakpoints (`--mark`, `done`, `_main`) are patched into the predecoded table, so they cost
  nothing otherwise.

## Differences from MPLAB's simulator

The directed tests found four places where `mdb` (MPLAB X v6.35) deviates from the datasheets.
By default pic18sim follows the datasheets. `--mdb-compat` reproduces `mdb`, and the validation
compares with that option on.

1. **A write to PCL takes 1 cycle in `mdb`, but 2 per the datasheets** ("if the PC is modified
   ... the instruction requires two cycles"). This changes cycle counts of code that does
   computed gotos with `MOVWF PCL` or `ADDWF PCL`. None of the validated XC8 programs, including
   micro-ecc, do this: XC8's switch tables and function-pointer calls didn't use it, so their
   cycle counts are the same in both modes.
2. **DC after `ADDWFC`, and DC and OV after `SUBWFB`/`SUBFWB`:** `mdb` first folds the carry or
   borrow into the second operand with 8-bit wraparound, then computes the flags from that sum.
   For example, `SUBWFB` with f=0x00, W=0x7F and borrow gives OV=1 in `mdb`, although
   0 − 127 − 1 = −128 doesn't overflow. C, Z, N and the result are correct in both.
3. **`NEGF` clears the read-only STATUS bits TO/PD (K42).**
4. **`RETURN 1`/`RETFIE 1` set STATUS bits 6:5 to 1 (Q84)** instead of restoring them.

Items 2-4 only affect STATUS bits that XC8 code doesn't test after those instructions. Each C
program gives the same result in both modes, and `validate.py` checks this.

## Checks

* **RDVIOL:** reading a GPR byte that has never been written is reported with its PC and
  address (first 20, then a count), and the exit status is 2. The check starts at `_main`,
  because the XC8 startup code uses FSR1 as a loop counter with dummy reads (`movf postdec1,w`)
  of arbitrary RAM. `movf x,f` on a never-written byte isn't reported either, because XC8 uses
  `movf postdec1,f` to step its software stack pointer on parts without `SUBFSR`. SFR reads are
  never reported.
* **UNIMPL:** an access to unimplemented data memory reads 0 and ignores writes, with a warning.

## Validation

`./validate.py` rebuilds what's needed and reruns the pic18sim side of every validation program
in about 25 s. It compares `result`, `expected`, a 32-bit FNV hash of everything the program
computed, and the exact cycle count with `mdb_ref.txt`, which was produced by `./validate.py --mdb`
with MPLAB X v6.35's simulator.

Devices: PIC18F57Q84 (`cpu_pic18f_v6`, SFRs at 0x000-0x4FF, 127-level stack), PIC18F47K42
(`cpu_pic18f_v6`, SFRs at 0x3800-0x3FFF, `MOVFFL` used heavily by XC8) and PIC18F46K22 ("egg",
12-bit data space). Every program runs on all three.

| Program | What it covers |
|---|---|
| `t_mini` | Minimal harness check. |
| `speed` | `../speed.c` (busy loop; only the config pragma differs). |
| `t_arith` (-O2, -O0, `-mstack=reentrant`) | 8/16/32/64-bit signed and unsigned add, sub, mul, div, mod, shifts and compares on edge values and random values; float add/mul/div/compare/convert. Covers the XC8 runtime library. |
| `t_ptr` (-O2, -O1, reentrant) | Pointer arithmetic, struct copy, 2-D arrays, `memcpy`/`memmove`/`memcmp`/`memset`, string functions, `const` tables in flash (table reads) and pointers that can point to flash or RAM. |
| `t_ctrl` (-O2, -O0, reentrant) | Dense switch (jump tables), sparse switch, function-pointer tables (PUSH/TOS calls), recursion to depth 20-24 (hardware stack), Ackermann. |
| `t_big` (-O2, -O0) | Arrays spanning many banks (above 0x1000 on the Q84, so `MOVFFL` is used), bit-fields, volatile bit operations. |
| `dir_1` .. `dir_4` | Directed instruction tests (about 1900 cases): every byte, bit, literal, skip and branch instruction on edge-case operands with STATUS preset to 0x00/0x1F; skips over 1-, 2- and 3-word instructions; `DAW`; STATUS/WREG/BSR as file operands; banked access; the indirect-addressing corner cases above (INDF through INDF, writes to the FSR via its own POSTINC, PLUSW with negative W, FSR wrap at both ends of the data space, `MOVFF POSTINC0,POSTINC0`); `ADDFSR`/`SUBFSR`/`MOVFFL`/`CALLW` (v6); PCL reads, computed gotos; `PUSH`/`POP`/TOS writes; `CALL`/`RETURN` fast; `RETLW`; all four `TBLRD` modes including TBLPTR wrap and config reads. Each case logs the resulting registers into RAM, and the log is hashed. |
| `uecc_small_L0`, `uecc_small_L1` | micro-ecc secp160r1 at `uECC_OPTIMIZATION_LEVEL` 0 and 1: public-key validation (pass and fail), compress, and decompress (modular square root). |
| `uecc_L1` | micro-ecc secp160r1 L1: key generation, signing and verification. |

At L0 a single secp160r1 scalar multiplication takes about 2.4 G cycles (13 minutes in `mdb`),
so the L0 test avoids scalar multiplication. The full `../test_all.c` sequence also runs in
pic18sim (`tests/t_uecc.c` with `-DUECC_FULL=1`).

### Results

pic18sim (with `--mdb-compat`) and `mdb` give identical `result`, `expected`, hash and cycle
counts for all 60 program × device runs. The table shows the shared values. A `?` result means
the program has no `result` variable (`speed`). The default (datasheet) mode gives the same
cycles for every C program, because XC8 never wrote PCL in them. The directed tests differ in
that mode only by their PCL-write cycles, plus the data-dependent hashing loop.

| Program | 18F57Q84 result / cycles | 18F47K42 result / cycles | 18F46K22 result / cycles |
|---|---|---|---|
| `t_mini` | 152 / 7776 | 152 / 7780 | 152 / 7776 |
| `speed` | ? / 9000017 | ? / 9000017 | ? / 9000017 |
| `t_arith_O2` | 188 / 48316334 | 188 / 48327062 | 188 / 48316334 |
| `t_arith_O0` | 188 / 56866741 | 188 / 56877469 | 188 / 56866741 |
| `t_arith_reent` | 188 / 50607971 | 188 / 51522843 | 188 / 50825975 |
| `t_ptr_O2` | 251 / 174679 | 251 / 178226 | 251 / 173814 |
| `t_ptr_O1` | 251 / 174679 | 251 / 178226 | 251 / 173814 |
| `t_ptr_reent` | 251 / 249370 | 251 / 232583 | 251 / 203646 |
| `t_ctrl_O2` | 15 / 161056 | 15 / 161538 | 15 / 160768 |
| `t_ctrl_O0` | 15 / 188739 | 15 / 189221 | 15 / 188451 |
| `t_ctrl_reent` | 231 / 172793 | 231 / 177116 | 231 / 173543 |
| `t_big_O2` | 150 / 1611364 | 162 / 1402122 | 147 / 762331 |
| `t_big_O0` | 150 / 1714818 | 162 / 1494012 | 147 / 824706 |
| `dir_1` | 45 / 1137983 | 73 / 1141045 | 45 / 1137638 |
| `dir_2` | 54 / 1136999 | 34 / 1138706 | 54 / 1136650 |
| `dir_3` | 177 / 1140963 | 2 / 1142671 | 18 / 1139760 |
| `dir_4` | 42 / 1131191 | 81 / 1131592 | 106 / 1143148 |
| `uecc_small_L0` | 1 / 315271609 | 1 / 224773133 | 1 / 218468153 |
| `uecc_small_L1` | 1 / 16315459 | 1 / 15332759 | 1 / 14817118 |
| `uecc_L1` | 1 / 420443556 | 1 / 397180405 | 1 / 384184431 |

Speed: 190-210 M instructions/s (230-260 M cycles/s) on the long runs (`uecc_L1`,
`t_arith`), measured with `-s` on this machine. That is about 70× faster than `mdb`. The whole
pic18sim side of `validate.py` (2.1 G instructions over 60 runs, each run done twice) takes
about 25 s.


## Known limitations

* No peripherals, interrupts, watchdog or sleep. `RETFIE` just returns (restoring the fast
  registers if requested). Peripheral SFRs read back whatever was last written, starting from 0
  rather than their POR values.
* Table writes and flash self-programming are ignored, with a warning.
* Configuration bits aren't interpreted. For example, STVREN is ignored and stack overflow is
  always an error, and the XINST bit is assumed off.
* The device-ID bytes (0x3FFFFE/F) read 0xFF unless they are in the HEX file.
* Instruction-set variants: the "pic18" variant (the oldest parts, such as the PIC18F452) is
  decoded like "egg", without the extended instructions. Only the "egg" and `cpu_pic18f_v6`
  variants have been validated against `mdb`.
* Silicon behaviour where the datasheet and `mdb` disagree (see above) couldn't be checked on
  hardware.
