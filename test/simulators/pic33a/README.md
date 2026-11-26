# pic33asim

Fast, cycle-accurate instruction-set simulator for the **dsPIC33A** (Microchip's 32-bit DSC core,
instruction set `cpu_p33a_isa_v1`: dsPIC33AK128MC106, dsPIC33AK512MPS512 and the other 58 dsPIC33AK
parts of the MPLAB X packs), written to develop and test micro-ecc (generic C and hand-written
dsPIC33A assembly) built with XC-DSC v4.00. Same interface as `../pic24/pic24sim` and
`../pic18/pic18sim`.

## Processor Documentation References

The instruction encodings, status flags, unified 24-bit memory map, DSP accumulators, RAW pointer stalls, and default cycle timings implement:
* **Microchip dsPIC33A Programmer's Reference Manual (DS70005540C)** — `cpu_p33a_isa_v1` instruction encodings (extracted into `pic33asim_pats.inc`), Table 2-2 (*Program Flow Instruction Timing*, cache-hit column with static branch prediction), and RAW address-register stall rules.
* **dsPIC33AK128MC106 / dsPIC33AK512MPS512 Family Data Sheets** and MPLAB X EDC `.PIC` device packs (extracted into `p33a_devices.h` by `gen_devices.py`).
* `../timing/TIMING.md` — Timer1-based empirical timing measurements of MPLAB X v6.35 `mdb` used by `--mdb-compat`.

## Build and run

```bash
./build.sh                                   # gcc -O2 pic33asim.c
./pic33asim -d dsPIC33AK128MC106 prog.elf
result=1 expected=1 cycles=8962499

# Compare datasheet timing vs MPLAB X v6.35 simulator timing and check peak stack usage:
./pic33asim -d dsPIC33AK512MPS512 --stack --mark _mark prog.elf
./pic33asim --mdb-compat -d dsPIC33AK512MPS512 --print _hash:4 prog.elf

# Run full validation suite (C tests + 2,935 directed ISA tests vs mdb):
./validate.py
```

| Option | Meaning |
|---|---|
| `-d DEVICE` | Device, any dsPIC33AK part (`dsPIC33AK128MC106`, `33AK512MPS512`, ... case-insensitive, `ds`/`PIC` prefix optional). Default dsPIC33AK128MC106. |
| `--mark SYM` | Print `@SYM <cycles>` each time execution reaches SYM (symbol or `0xADDR`, repeatable). |
| `--mark-regs` | Also print W0-W3 at each mark. |
| `--done SYM` | Stop symbol (default `_done`, i.e. `done()` in C; use `--done _pass` etc.). |
| `--check-from SYM` | Start the uninitialised-RAM read check here (default `_main`). |
| `--stack` | Print the stack high-water mark (bytes above W15 at `main`). |
| `--print SYM[:N]` | Print the N-byte (default 4) little-endian value of a data symbol at exit. |
| `--dump SYM\|ADDR:N` | Hex dump of N data bytes at exit. |
| `--mdb-compat` | Reproduce MPLAB X's simulator (timing and the semantic deviations listed below). |
| `-l N` | Cycle limit (default 20e9). |
| `-s` | Statistics (instructions, cycles, speed) on stderr. |
| `-t N` | Trace the first N instructions to stderr. |
| `--no-dptr-stall` | (datasheet timing) don't count RAW stalls on destination pointers. |

Input is the XC-DSC `.elf` (or a `.hex` plus the `.elf` for symbols). At exit it prints
`result=<_result> expected=<_expected> cycles=<N>` (32-bit values; cycles = instruction cycles from
reset to the first instruction of `done`). Exit status: 0 ok; 1 error (illegal/unimplemented
instruction, execution of unprogrammed flash or outside flash, address error trap (misaligned
word/long access, odd branch target), stack error (W15 > SPLIM after SPLIM was written, W15 below
RAM, W15 misaligned), math error (divide by zero), write to program memory, BREAK/RESET/PWRSAV,
CTXTSWP to another context, FPU arithmetic); 2 warnings (reads of never-written RAM after `main`,
unimplemented addresses, misaligned accesses in `--mdb-compat` mode); 124 cycle limit.

Speed: 120-135 M simulated instructions/s on this machine (`validate.py` prints the aggregate,
e.g. `76770165 instructions in 0.62 s = 124 M instructions/s`). Instructions are decoded once into a
table, the most frequent forms (register-direct 32-bit ALU/shift/compare/move, push/pop) have
specialised handlers, NEOP padding is folded into the preceding 16-bit instruction.

## Files

| File | Purpose |
|---|---|
| `pic33asim.c` | The simulator. |
| `pic33asim_decode.inc` | Decoder: 32/64-bit instructions by PRM encoding pattern (field letters extracted generically), 16-bit instructions by class. |
| `gen_pats.py` → `pic33asim_pats.inc` | Encoding patterns generated from the PRM (DS70005540C) encodings (`../ref/enc.txt`, extracted by `../ref/extract_isa.py`). |
| `gen_devices.py` → `p33a_devices.h` | Device table (memory map, flash/RAM/config regions, every SFR with POR/implemented/read-only masks, core register reset values) for all 60 dsPIC33AK parts, from the edc `.PIC` files. `test_devices.c` cross-checks it against the linker scripts. |
| `build.sh` | Build script. |
| `validate.py`, `mdb_ref.txt`, `mdb_ref_isa/` | Validation against saved MPLAB X simulator (mdb) references (below). |
| `build_test.sh`, `mdb33a.sh` | Build one test program; run it in mdb (global lock, marks, memory dumps). |
| `tests/gen_isa.py` → `tests/t_isa*.c/_asm.s`, `cmp_isa.py`, `known_isa_diffs.txt` | Directed instruction tests: 2839 cases (each: load W0-W3/SR, run 1-6 instructions, store W0-W3/SR), compared word by word with mdb. |
| `tests/` | Validation programs (`t_*.c`, `simtest.h`, `t_uecc.c`). |
| `../timing/TIMING.md` | mdb timing measurements (Timer1-based) that the `--mdb-compat` timing follows. |

## Model

* Unified 24-bit address space: SFRs 0x0000-0x3FFF (and the high SFR blocks), RAM from 0x4000, flash
  at 0x800000 (read with ordinary data reads; XC-DSC's const data needs no PSV/paging), config and
  OTP regions; unimplemented addresses are reported. W0-W15, SR, ACCA/ACCB and the F registers are
  not memory-mapped. Reset: PC = the address stored in the reset vector word, W15 = start of RAM,
  CORCON = 0x20.
* Instructions: the complete integer instruction set with all addressing modes (register direct,
  indirect, pre/post inc/dec, [Ws+Wb], [Ws+slit12] scaled, file register, SR as operand), byte
  (`.b` merge, `.bz` zero-extend), word (zero-extend) and long forms, 16-bit, 32-bit and 2-word
  encodings: ALU (3-operand, lit7/lit16/f forms, AND1), shifts/rotates incl. multi-bit by literal/Wb
  and ASRM/LSRM/SLM (count saturated at 32, as XC-DSC's 64-bit shift sequences require), CP/CPB/CP0,
  bit operations (BSET/BCLR/BTG/BTST/BTSTS, BSW, bit number in Wb), BFEXT/BFINS (register, f,
  literal), MOV in all forms (incl. MOV.L #lit32, MOV.SL #lit24, MOVS, [W15-lit]/[W14+slit] short
  forms, MOVIF, EXCH, SWAP, SE/ZE), MUL (SS/SU/US/UU, .w/.l/.d 32x32->64, literal, MUL f),
  DIV/DIVF (16/16, 32/16, 32/32, under REPEAT; result computed in the first iteration), FF1L/FF1R/FBCL,
  FLIM/FLIM.V/MIN/MAX, REPEAT (literal/Wn; NEOP padding after REPEAT skipped), DTB, BRA/Bcc (all
  conditions incl. OA/OB/SA/SB), BRA Wn, GOTO/CALL (literal/Wn), RCALL (relative/Wn), RETURN, RETLW,
  RETFIE, LNK/ULNK, PUSH/POP f, DISICTL, BREAK/RESET/PWRSAV (stop), NOP/NOPR/NEOP.
* DSP: accumulators (72-bit), CLR/ADD/SUB/NEG/MIN/MAX acc, LAC/LLAC/LUAC, SAC/SACR/SLAC/SUAC,
  ADD/SUB Ws to acc, SFTAC, NORM, MAC/MSC/MPY/MPYN/SQR/SQRAC/SQRN/SQRSC/ED/EDAC with X/Y prefetch
  modes and accumulator write-back, MULISS/MULIUU/MULFSS/... (32x32 -> acc), CORCON US/IF/RND/SATA/
  SATB/SATDW/ACCSAT. Integer-mode multiply-accumulate (MULIxx, MAC/SQR with CORCON.IF = 1) matches mdb;
  fractional-mode details and the OA/SA flags do not (see Discrepancies).
* FPU: only register moves (MOV Fs<->Ws/[Wd]/[Wd+slit], MOV.L #lit32,Fd, PUSH/POP Fs, FSR/FCR AND/IOR,
  as used by setjmp/crt0); arithmetic stops with an error (XC-DSC doesn't emit it for micro-ecc).
* Status flags C, Z (sticky for ADDC/SUBB/SUBBR/CPB/ASRM/LSRM/SLM), OV, N, RA, OA/OB/SA/SB/OAB/SAB.
* SPLIM / stack underflow / W15 alignment checks; misaligned word/long accesses are address error
  traps; reads of never-written RAM are reported (after `main`).
* Timer1 (internal clock, prescaler, PR1 period) is the only peripheral; no interrupts.

### Timing

Default (PRM DS70005540C): 1 cycle per instruction except MOV.L #lit32, BFEXT/BFINS f/#lit, ED/EDAC,
EXCH, ASRM/LSRM/SLM, FLIM.V, MIN.V/MAX.V, MOVXF (2), BRA/CALL/GOTO/RCALL Wn (PRM Table 2-2 cache hit:
5), RETURN/RETLW 6, RETFIE 7, BREAK 3, NEOP 0; conditional branches and DTB with static prediction
(backward taken / forward not taken) cost 1 if predicted correctly and 3 if mispredicted; RAW stall
(+1) when an instruction uses as address pointer a W register written by the previous instruction
(direct destination or pre/post-modified destination pointer; CALL/RCALL write W15).

`--mdb-compat` (MPLAB X v6.35 simulator, measured in `../timing/TIMING.md`): no RAW stalls, no
branch prediction/cache effects: every branch, taken or not, DTB, BRA/GOTO/CALL/RCALL literal = 1;
BRA Wn = 1; GOTO/CALL/RCALL Wn = 2; RETURN/RETLW = 3; RETFIE = 4; MOV.L #lit32,Wn, BFEXT/BFINS f/#lit,
ED/EDAC = 2; EXCH, ASRM/LSRM/SLM, FLIM(.V), MIN.V/MAX.V, MOV.L #lit32,Fd = 1; REPEAT = 1 + n+1
executions of the target at its own cost; no memory wait states (RAM, flash constants, SFRs).

### MPLAB X simulator deviations reproduced by `--mdb-compat`

Found with the directed tests; the default mode follows the PRM.

* Misaligned word/long accesses are performed (little-endian, unaligned) instead of trapping.
* SUBB #lit16,Wn computes Wn - lit - C (instead of Wn - lit - !C).
* 16-bit ADD #lit5,Wn sets OV = C.
* AND/IOR/XOR #lit16,SR use Wn (the register field) instead of SR as the source operand.
* RLC/RLNC/RRC/RRNC `.bz` only move the byte (N, Z set, C unchanged); SL.bz clears C.
* ASR by Wb uses all 32 bits of Wb as the count; LSR/SL by Wb use Wb[5:0] (PRM: Wb[15:0]).
* MOVS.w #slit16,Wd zero-extends (PRM: sign-extends).
* ZE leaves the flags unchanged; NEG f leaves the flags unchanged.
* FBCL.w zero-extends its result; FBCL.l of a negative value returns -31 with C = 1.
* FLIM/MIN/MAX compare unsigned.
* BFEXT/BFINS with a 32-bit wide field do nothing.
* BSET/BCLR/BTG/BTSTS.b on an odd file address write the modified byte back as a zero-extended
  32-bit value at that address (the 3 following bytes are cleared).
* NEG acc computes the one's complement.

Semantics taken from mdb in both modes (the PRM is silent or ambiguous): BTST.Z/BTSTS.Z set Z = !bit
and BSW.Z writes !Z; SWAP.w keeps Wn[31:16]; SLM's sticky Z is computed on the bits shifted out;
divide flags (see `do_div`); the 16-bit [W15-lit] form with lit field 0 means [W15-128]; 16-bit
BSET/BCLR/BTG/BTST(S) operate on the whole 32-bit register.

## Validation

`./validate.py` builds every program for both devices with XC-DSC v4.00 (`-O0/-O1/-O2/-Os`), runs
`pic33asim --mdb-compat` and compares result, expected, hash and cycles with the saved mdb results
(`mdb_ref.txt`, MPLAB X v6.35); the directed tests are compared case by case (`cmp_isa.py`).
`./validate.py --mdb` fills missing references (serially, under `/tmp/mdb33a.lock`).

Results (`./validate.py`, pic33asim --mdb-compat vs MPLAB X v6.35 mdb; cycles are exact in every
program, including the mismatching ones):

| program | MC106 cycles (sim = mdb) | MPS512 cycles (sim = mdb) | result/hash |
|---|---|---|---|
| t_mini | 626 | 626 | match |
| t_arith_O2 / _O0 | 2777027 / 4397440 | same | **hash differs**: DIVFL (`__builtin_divf_32`) LSB quirk, see below |
| t_ptr_O2 / _O0 | 17653 / 44127 | 17662 / 44244 | match (O2 does 16 misaligned long accesses: trap on hardware, warning in --mdb-compat) |
| t_ctrl_O2 / _O1 | 70461 / 83634 | 70470 / 83643 | match |
| t_big_O2 / _O0 | 165619 / 561482 | 838963 / 3033483 | match |
| t_dsp_O2 / _O0 | 9096 / 23771 | 9113 / 23787 | **hash differs**: fractional-mode DSP details |
| t_tmr1 | 2184 | 2196 | match (Timer1 values too) |
| uecc_L1_O2 (secp160r1, word size 4) | 8962499 | 8962511 | match (result=1) |
| uecc_L1_O1 | 11576527 | 11576538 | match |
| uecc_L1_Os | 9352908 | 9352920 | match |
| t_isa0..6 directed tests | 2935 cases | - | 2791 identical; 144 listed in `known_isa_diffs.txt` (22 overflowing divides, 22 DIVFL LSB cases, 100 fractional-DSP/OA-SA-flag cases) |

Default (datasheet) timing for comparison: uecc_L1_O2 9636192 cycles (+7.5 % vs mdb: RAW stalls,
RETURN 6 and branch mispredictions), uecc_L1_O1 13507190, uecc_L1_Os 10710184.

## Discrepancies / limitations

* **Divide**: overflowing divides (quotient doesn't fit) give algorithm-dependent quotient,
  remainder and flags in mdb (and presumably hardware); pic33asim returns the truncated exact result.
  For DIVFL mdb's quotient is sometimes 1 LSB off the truncated value with an uncorrected (wrong-sign)
  remainder; pic33asim returns the exact truncated quotient (affects `__builtin_divf_32` in t_arith).
  Divide flags are a fit to mdb (exact on all non-overflowing directed cases except DIVFL).
* **DSP fractional mode**: MULFxx/MPY/MAC/MSC in fractional mode (CORCON.IF = 0), word-sized
  integer MPY/MSC and the OA/SA flag rules of mdb are not reproduced (t_dsp). Integer-mode
  multiply-accumulate (MULISS/MULIUU/..., MAC/SQR with IF = 1, SAC/SLAC/SUAC/LAC/LLAC/LUAC/SFTAC/ADD)
  matches mdb. In --mdb-compat the 64-bit products are sign-extended to the 72-bit accumulator even
  in unsigned mode, as mdb does (the PRM says zero-extended), so unsigned MAC accumulation of carries
  above bit 63 differs between the two modes.
* mdb deviations from the PRM that are reproduced only with `--mdb-compat` are listed above; without
  it pic33asim follows the PRM, so results of code relying on those details differ (e.g. t_arith/t_dsp
  hashes in default mode).
* The datasheet timing (default) is not validated against hardware: PRM Table 2-2 gives ranges for
  cache misses (the model uses the cache-hit column), and the exact misprediction penalty and RAW
  stall rules are taken from the PRM text.
* Not simulated: interrupts/traps vectoring (traps stop the simulation), peripherals other than
  Timer1 (other SFRs are plain storage with POR values), FPU arithmetic, W-register context switching
  (CTXTSWP), modulo/bit-reversed addressing (MOVR is executed as MOV, MODCON warns), PSV/NVM writes,
  MOVXF (2-word MOV to extended f; not emitted by XC-DSC, its address field layout is a guess).
* Timer1 starts counting 3 cycles after TON is set and 1 cycle after a TMR1 write (as mdb).
