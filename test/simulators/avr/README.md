# AVR Simulators (`avr_full_sim`, `avr_prof_sim`, `avr_isr_sim`)

Fast, cycle-accurate instruction-set simulators for the 8-bit **AVRe+ (ATmega2560, 22-bit PC)** core, written to test, profile, and benchmark `micro-ecc` built with `avr-gcc`.

All three binaries share the same AVRe+ core and timing model:
* `avr_full_sim.c` -> `avr_full_sim`: plain cycle-accurate simulator.
* `avr_prof_sim.c` -> `avr_prof_sim`: adds a per-PC cycle profiler (`AVR_PROF=<file>`).
* `avr_isr_sim.c` -> `avr_isr_sim`: adds an ISR stack-safety and uninitialized-read checker (`ISR_LO`/`ISR_HI`/`TRACE`).

## Processor Documentation References

The instruction decoding, status register (`SREG`) flag definitions, addressing modes, and cycle counts implement:
* **Microchip AVR® Instruction Set Manual (DS40002198)** — instruction encodings, `SREG` flag equations (`I, T, H, S, V, N, Z, C`), and AVRe / AVRe+ cycle counts (22-bit PC column for `CALL`, `RCALL`, `ICALL`, `EICALL`, `RET`, `RETI`).
* **ATmega640/1280/1281/2560/2561 Complete Datasheet (DS40002211)** — Section 36 (*Instruction Set Summary*), memory map (`SPL`/`SPH` at `0x5D`/`0x5E`, `SREG` at `0x5F`, `EIND` at `0x5C`, `RAMPZ` at `0x5B`, `UCSR0A` at `0xC0`, `UDR0` at `0xC6`), 256 KB flash (128K x 16-bit words), 22-bit PC, and 8 KB internal SRAM (`SP` reset to `0x21FF`).

> **Core family note:** Timing matches **AVRe+** (ATmega2560: `ST`/`STD`/`PUSH`/`STS` = 2 cycles, `CALL`/`RET`/`RETI` = 5 cycles, `RCALL`/`ICALL`/`EICALL` = 4 cycles). It does **not** model AVRxt (ATtiny0/1/2-series, AVR-Dx), where `ST`/`PUSH` take 1 cycle and `LD`/`LDS` differ.

## Build

```bash
gcc -O2 -Wall -Wextra -o avr_full_sim avr_full_sim.c
gcc -O2 -Wall -Wextra -o avr_prof_sim avr_prof_sim.c
gcc -O2 -Wall -Wextra -o avr_isr_sim  avr_isr_sim.c
```

## Usage & Examples

All three simulators take a raw binary image (`.bin` produced by `avr-objcopy -O binary`) and an optional cycle limit (default `5,000,000,000`):

```bash
./avr_full_sim prog.bin [cycle_limit]
```

### Example 1: Compile and benchmark an AVR program with cycle markers

```c
#include <stdint.h>
#define UCSR0A (*(volatile uint8_t *)0x00C0)
#define UDR0   (*(volatile uint8_t *)0x00C6)
#define MARK_START() (*(volatile uint8_t *)0x00F0 = 1)
#define MARK_STOP()  (*(volatile uint8_t *)0x00F1 = 1)
#define SIM_EXIT(c)  (*(volatile uint8_t *)0x00FF = (c))

static void putc_u(char c) { while (!(UCSR0A & 0x20)) {} UDR0 = (uint8_t)c; }

int main(void) {
    MARK_START();
    /* ... code under test ... */
    MARK_STOP();   /* prints elapsed cycles to stdout (includes the 2-cycle stop store) */
    putc_u('\n');
    SIM_EXIT(0);
    return 0;
}
```

```bash
avr-gcc -mmcu=atmega2560 -Os -std=gnu99 bench.c -o bench.elf
avr-objcopy -O binary bench.elf bench.bin
./avr_full_sim bench.bin
```

### Example 2: Per-PC cycle profiling (`avr_prof_sim`)

```bash
AVR_PROF=/tmp/avr.prof ./avr_prof_sim bench.bin
# Writes "<byte-pc-hex> <cycles>" lines terminated by "END" on every write to 0x00F1.
```

### Example 3: ISR stack-safety & uninitialized-read checking (`avr_isr_sim`)

```bash
# Check a specific function's byte-PC range [0x1200, 0x1800) for writes below SP
# via indirect ST/STD (ISRVIOL, regardless of SREG.I; direct STS is unchecked),
# reads of stack bytes invalidated while SREG.I=1 (RDVIOL), and non-atomic SP
# updates (SPVIOL, checked globally across the whole program):
ISR_LO=0x1200 ISR_HI=0x1800 ./avr_isr_sim bench.bin
# Prints RDVIOL / ISRVIOL / SPVIOL lines and an exit summary:
#   ISR_SUMMARY st_below_sp=0 nonatomic_sp=0 rd_invalid=0
```

## Memory Map & Test MMIO Ports

* **Flash:** 128K x 16-bit words (256 KB, `PC_MASK = 0x1FFFF`), loaded from offset 0 of the `.bin` file.
* **Data space:** 64 KB flat SRAM (`SRAM_MASK = 0xFFFF`), zero-initialized except `UCSR0A` (`0x00C0`) = `0x20` (`UDRE0` always ready) and `SP` (`0x005D..0x005E`) = `0x21FF`.
* **Test MMIO ports** (triggered by direct `STS` on all three simulators, and also by indirect `ST`/`STD` on `avr_full_sim` and `avr_prof_sim`):

| Address | Action on Write | Notes |
|---|---|---|
| `0x00C6` (`UDR0`) | `putchar(val)` to stdout | Keeps `UCSR0A` (`0x00C0`) = `0x20` so standard ATmega2560 UART polling works identically on QEMU. |
| `0x00F0` | Start cycle marker | Latches `cpu_cycles` at end of the start instruction (`avr_prof_sim` starts collecting). |
| `0x00F1` | Stop cycle marker | Prints `cpu_cycles - latch` (`%llu`, no newline) to stdout, including the stop store (2 cycles). `avr_prof_sim` dumps & resets histogram. |
| `0x00FF` | `exit(val)` | Normal exit with status `val` (`avr_isr_sim` prints `ISR_SUMMARY` to stderr). |

* Execution also exits cleanly (`status 0`) on `BREAK` (`0x9598`) or `SLEEP` (`0x9588`), and exits with `status 1` on illegal opcodes or exceeding `cycle_limit`.

## Differences from `qemu-system-avr` (`-M mega2560`)

| Area | `avr_full_sim` / `avr_prof_sim` / `avr_isr_sim` | `qemu-system-avr -M mega2560` |
|---|---|---|
| **Instruction semantics & flags** | Matches DS40002198 (ALU, shifts, `MUL`/`MULS`/`MULSU`/`FMUL`/`FMULS`/`FMULSU`, `ADIW`/`SBIW`, skips, `LPM`/`ELPM`, 22-bit `CALL`/`RET`). | Matches `avr_full_sim` byte-for-byte on directed ISA and `micro-ecc` tests. |
| **Cycle timing** | **Cycle-accurate** per DS40002198 / ATmega2560 DS40002211 (verified 97/97 cases, 0 mismatches). | **Not cycle-accurate.** Without `-icount`, Timer1 tracks host wall-clock time; with `-icount shift=N`, QEMU advances `2^N` ns per *instruction* regardless of whether an instruction is 1 cycle (`NOP`), 2 cycles (`MUL`/`LD`), 3 cycles (`LPM`), or 4-5 cycles (`RCALL`/`RET`). |
| **Input format** | Raw binary (`.bin` via `avr-objcopy -O binary`). | ELF directly (`-bios prog.elf`). |
| **Peripherals & interrupts** | None (only `UDR0`/`UCSR0A` TX stub and test MMIO ports `0x00F0`/`0x00F1`/`0x00FF`). | Models ATmega2560 USART, 16-bit timers (`TCNT1`), and interrupts. |
| **Exit / profiling / ISR checks** | Exits cleanly on `0x00FF`, `BREAK`, or `SLEEP`; built-in cycle markers, profiler, and ISR stack checker. | Does not exit on `BREAK` or `0x00FF` (must be stopped externally when output completes). |
| **Unimplemented AVR opcodes** | `SPM`, `DES`, `LAC`/`LAS`/`LAT`/`XCH` (XMEGA-only). `WDR` executes as 1-cycle `NOP`. | Implements `SPM` / `WDR` as part of full ATmega2560 model. |

## Verification

Verified during development with two automated test suites (external validation harnesses not bundled in this directory):
1. **`avr_cycle_test.py` (DS40002198 / DS40002211 table check):** **97/97 instruction & addressing-mode cases, 0 mismatches** across `avr_full_sim`, `avr_prof_sim`, and `avr_isr_sim` (after fixing an initial +1 cycle bug on `RCALL`/`ICALL`/`EICALL`, implementing `FMUL`/`FMULS`/`FMULSU` and `WDR`, adding `SRAM_MASK` bounds masking on `LDD`/`STD`/`RET`/`CALL`, and routing indirect `ST`/`STD` stores through the MMIO hook in `avr_full_sim`/`avr_prof_sim`).
2. **`avr_diff_qemu.py` (differential test vs `qemu-system-avr -M mega2560`):** **Byte-identical output** (`ISA=38b04cca`, `UECC=1 HASH=092d3a8e`) covering ~3,000 directed edge-case ALU/logic/shift/rotate/`MUL`/`MULS`/`MULSU`/`FMUL`/`FMULS`/`FMULSU`/`ADIW`/`SBIW`/`LPM` flag+result checks and full `micro-ecc` `secp160r1` L4 keygen + ECDH + sign + verify.
