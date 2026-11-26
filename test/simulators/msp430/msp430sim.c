/*
 * msp430sim - fast, cycle-accurate simulator for the classic MSP430 CPU
 * (MSP430x1xx / x2xx / x4xx "CPU", *not* MSP430X/CPUX), intended for
 * benchmarking and testing micro-ecc.
 *
 * Build:  cc -O2 -o msp430sim msp430sim.c      (msp430sim_core.inc must be
 *         in the same directory; it is #included three times to produce
 *         specialised plain / profiling / ISR-checking interpreter loops)
 *
 * Usage:  msp430sim [options] prog.elf [cycle_limit]
 *   -p        profiler mode (also enabled if env MSP_PROF is set)
 *   -i        ISR-safety checker mode (also enabled if env MSP_ISR is set)
 *   -n        no hardware multiplier (0x130..0x13F behave as plain RAM);
 *             also env MSP_NOHWMULT=1.  Use for -mhwmult=none builds.
 *   -r        AVR-sim compatible marker output: a write to 0x01F1 prints the
 *             bare cycle count ("%llu", no newline) to stdout.  Default is
 *             "@cycles <n>\n" on stderr, so stdout stays identical to
 *             msp430-elf-run.
 *   -s        print statistics (cycles, instructions, wall time, MIPS) to
 *             stderr at exit (also env MSP_STATS=1)
 *   -S        disable the GNU-sim syscall (CALL #0x180+n) and TI CIO
 *             (C$$IO$$ breakpoint) emulation
 *   cycle_limit  default 5000000000; on reaching it the sim prints a message
 *             and exits with status 124.
 *
 * Memory map: flat 64 KB, everything readable/writable/executable (no flash
 * protection, no wait states).  Execution starts at the address stored in the
 * reset vector 0xFFFE (falls back to the ELF entry point if that is 0/FFFF),
 * with SR = 0 and all registers 0, exactly like a hardware reset; the crt0
 * sets up SP.  The 4-cycle reset sequence (Table 3-16) is not counted.
 * ELF PT_LOAD segments are loaded at their *physical* (load) address, i.e.
 * what would be programmed into flash; crt0 copies .data to RAM.
 *
 * Test I/O ports (writes; reads return the last written byte like RAM):
 *   0x01F0  cycle marker start: latch the cycle counter (profiler: start
 *           collecting; ISR checker: remember GIE)
 *   0x01F1  cycle marker stop: print cycles elapsed since the latch
 *           (profiler: dump + reset histogram; ISR checker: check GIE equal
 *           to the value at the start marker)
 *   0x01F2  putchar(low byte) to stdout
 *   0x01FF  exit(low byte)
 * Note: on a real F1611 0x01F0-0x01F6 are DMA channel 2 registers; DMA is not
 * simulated (and not used by the tests).  Marker cycle counts include the
 * full cost of the stop instruction (e.g. MOV.B #1,&0x01F1 = 4 cycles) and
 * none of the start instruction (the latch happens at its end).
 *
 * Program termination:
 *   - write to 0x01FF (exit code = byte written)
 *   - "JMP $" (0x3FFF, the TI libgloss _exit for -mmcu builds): exit with
 *     status R12 & 0xFF (msp430-elf-run reports 0 here)
 *   - CPUOFF set in SR (no interrupt sources exist): exit with R12 & 0xFF
 *   - GNU-sim syscall CALL #0x181 (SYS_exit, -msim builds): exit(R12)
 *   - illegal instruction: message, exit status 125
 *
 * printf support (compatible with msp430-elf-run):
 *   - TI CIO: the TI libgloss write() fills __CIOBUF__ and calls C$$IO$$;
 *     when PC reaches the symbol C$$IO$$ the sim performs the request
 *     (write / read(EOF) / others fail).  Both symbols are found in .symtab.
 *   - GNU sim syscalls: CALL to 0x0180..0x01BF performs syscall
 *     (target & 0x3F) with args in R12..R15, result in R12, and the CALL is
 *     otherwise skipped (no push/jump), like msp430-elf-run.  Implemented:
 *     exit(1), write(5), read(4)->0, close(3)->0, others -> -1.
 *
 * Hardware multiplier (MPY16, SLAU049 chapter 7) at 0x130-0x13F, see
 * hwmult_write() below.  The result registers are updated immediately when
 * OP2 is written, so the result can be read by the very next instruction
 * (SLAU049 7.2: "the result is available in the next instruction ... ";
 * the documented exception -- a NOP is needed if the result is read with
 * the indirect / indirect-autoincrement mode by the very next instruction --
 * is NOT modelled; the result is always available).  The multiplier takes
 * no extra CPU cycles.
 *
 * Profiler (-p / MSP_PROF=file): per-PC cycle histogram, collected between a
 * start marker (0x01F0) and a stop marker (0x01F1); at each stop marker the
 * histogram is appended to the file named by MSP_PROF as lines
 * "<pc hex> <cycles>" followed by "END" (same format as avr_prof_sim, but PCs
 * are byte addresses).  MSP_PROF_ALL=1 additionally profiles from reset and
 * dumps at exit.
 *
 * ISR-safety checker (-i / MSP_ISR=1): models that an interrupt may be
 * accepted at any instruction boundary where GIE is (or was, at the previous
 * boundary - the instruction after DINT is still interruptible) set, and
 * that it clobbers ISR_DEPTH (default 64) bytes below SP.  Reports
 *   RDVIOL  pc addr sp   a data read of a byte that was below SP at an
 *                        interruptible boundary since it was last written
 *   ISRVIOL pc addr sp   a store into [SP-ISR_DEPTH, SP) while interruptible
 *   GIEVIOL pc           GIE at a stop marker differs from GIE at the start
 *   and a summary (incl. the longest GIE-off stretch inside the PC range)
 *   at exit.  Only instructions with ISR_LO <= pc < ISR_HI are checked.
 *   Env: ISR_LO, ISR_HI, ISR_DEPTH, ISR_GIE=1 (start with GIE set at reset),
 *   TRACE=file (instruction + memory access trace inside the range).
 *   Non-atomic SP updates (an AVR issue) cannot happen on the MSP430: SP is
 *   a CPU register written by single instructions.
 *
 * ---------------------------------------------------------------------------
 * Cycle tables (MSP430x1xx Family User's Guide, SLAU049F, section 3.4.4)
 *
 * Table 3-16, interrupt and reset cycles:  RETI 5, interrupt accept 6,
 *   WDT reset 4, reset (RST/NMI) 4.   (Only RETI is relevant here.)
 *
 * Table 3-14, Format II (single operand) instruction cycles and length:
 *   Addressing mode   RRA,RRC,SWPB,SXT   PUSH   CALL   Length
 *   Rn                1                  3      4      1
 *   @Rn               3                  4      4      1
 *   @Rn+              3                  5      5      1
 *   #N                (n/a, see below)   4      5      2
 *   X(Rn)             4                  5      5      2
 *   EDE               4                  5      5      2
 *   &EDE              4                  5      5      2
 *
 * Jumps (format III): all 2 cycles, taken or not, length 1.
 *
 * Table 3-15, Format I (double operand) instruction cycles and length:
 *   Src     Dst      Cycles Length    Example
 *   Rn      Rm       1      1         MOV R5,R8
 *           PC       2      1         BR R9
 *           x(Rm)    4      2         ADD R5,4(R6)
 *           EDE      4      2         XOR R8,EDE
 *           &EDE     4      2         MOV R5,&EDE
 *   @Rn     Rm       2      1         AND @R4,R5
 *           PC       2      1         BR @R8
 *           x(Rm)    5      2         XOR @R5,8(R6)
 *           EDE      5      2         MOV @R5,EDE
 *           &EDE     5      2         XOR @R5,&EDE
 *   @Rn+    Rm       2      1         ADD @R5+,R6
 *           PC       3      1         BR @R9+
 *           x(Rm)    5      2         XOR @R5,8(R6)
 *           EDE      5      2         MOV @R9+,EDE
 *           &EDE     5      2         MOV @R9+,&EDE
 *   #N      Rm       2      2         MOV #20,R9
 *           PC       3      2         BR #2AEh
 *           x(Rm)    5      3         MOV #0300h,0(SP)
 *           EDE      5      3         ADD #33,EDE
 *           &EDE     5      3         ADD #33,&EDE
 *   x(Rn)   Rm       3      2         MOV 2(R5),R7
 *           PC       3      2         BR 2(R6)
 *           TONI     6      3         MOV 4(R7),TONI
 *           x(Rm)    6      3         ADD 4(R4),6(R9)
 *           &TONI    6      3         MOV 2(R4),&TONI
 *   EDE     (same as x(Rn))
 *   &EDE    (same as x(Rn))
 *
 * Interpretation choices (see also README.md "Timing doubts"):
 *  - Constant-generator operands (R3 all modes, R2 with As=10/11: #0 #1 #2
 *    #-1 #4 #8) are register-mode reads with no extension word, so they are
 *    timed as "Rn" (e.g. INC 2(R5) = ADD #1,2(R5) = 4 cycles, CLR R5 = 1,
 *    PUSH #8 = 3).  &EDE (R2, As=01) is timed as EDE/x(Rn).
 *  - "Rm"/"PC" means register-mode destination; any register other than
 *    R0 (including SR and R3) uses the Rm column.
 *  - #N for RRA/RRC/SWPB/SXT is meaningless (it would modify the extension
 *    word); timed like @Rn+ (3 cycles).
 *  - MOV/BIT/CMP have the same timing as the other format-I instructions on
 *    the classic CPU (the MSP430X reductions do not apply).
 *  - @PC (As=10 with R0) is timed as @Rn; X(PC) (symbolic) as x(Rn).
 * ---------------------------------------------------------------------------
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int16_t s16;
typedef int8_t s8;

#define SR_C 0x0001
#define SR_Z 0x0002
#define SR_N 0x0004
#define SR_GIE 0x0008
#define SR_CPUOFF 0x0010
#define SR_V 0x0100

#define LIKELY(x) __builtin_expect(!!(x), 1)
#define UNLIKELY(x) __builtin_expect(!!(x), 0)
#define ALWAYS_INLINE inline __attribute__((always_inline))

/* ------------------------------------------------------------------------ */
/* Machine state                                                            */

static u8 mem[0x100000 + 16]; /* 64 KB classic, 1 MB CPUX */
static u16 R[16];

/* Pre-decoded instruction cache, one entry per word address. */
typedef struct {
  u8 op;     /* OP_xxx, 0 = not decoded */
  u8 sreg;   /* source / single operand register */
  u8 dreg;   /* destination register */
  u8 smode;  /* S_xxx */
  u8 dmode;  /* D_xxx */
  u8 cyc;    /* cycles */
  u8 len;    /* length in bytes */
  u8 hook;   /* 1: CIO breakpoint at this PC */
  u16 sx;    /* source immediate / absolute address / index / jump target */
  u16 dx;    /* destination absolute address / index */
} insn_t;

static insn_t dc[0x8000];
static u8 codemap[0x8000]; /* word is part of a decoded instruction */

enum { S_REG = 0, S_IMM, S_ABS, S_IDX, S_IND, S_INC };
enum { D_REG = 0, D_ABS, D_IDX };

/* Opcodes.  Format I: 0x20 + 2*opc4 + bw (opc4 = 4..15) -> 0x28..0x3F.
 * Format II: OP2_BASE + 2*op3 + bw.  Jumps: OPJ_BASE + cond. */
enum {
  OP_UNDEC = 0,
  OP_ILL = 1,
  OP_JMPSELF = 2,
  OP2_BASE = 0x08, /* 0x08..0x15: RRC,SWPB,RRA,SXT,PUSH,CALL,RETI (x2 bw) */
  OPJ_BASE = 0x18, /* 0x18..0x1F */
  OP1_BASE = 0x20,
};
#define F1(opc, bw) (OP1_BASE + 2 * (opc) + (bw))
#define F2(op3, bw) (OP2_BASE + 2 * (op3) + (bw))

/* Simulator configuration / bookkeeping */
static uint64_t g_cycles, g_insns, g_limit = 5000000000ULL;
static uint64_t cyc_latch;
static int opt_hwmult = 1, opt_raw_markers = 0, opt_stats = 0, opt_sys = 1;
static int mode_prof = 0, mode_isr = 0;
static int cio_valid = 0;
static u16 cio_bp, cio_buf;
static struct timespec t_start;

/* hardware multiplier state */
static u16 mpy_op1;
static int mpy_mode; /* 0 MPY, 1 MPYS, 2 MAC, 3 MACS */

/* profiler */
static int prof_on = 0;
static uint64_t *prof_hist;
static unsigned prof_n = 0x8000; /* histogram entries (words): 64 KB classic, 1 MB CPUX */
static const char *prof_file;

/* ISR checker */
static u8 shvalid[0x100000];
static u32 rng_lo = 0, rng_hi = 0x10000;
static unsigned isr_depth = 64;
static int isr_gie_prev = 0, isr_intr_now = 0;
static u32 last_inv_sp = 0x20000;
static unsigned long isr_rdviol, isr_wrviol, isr_gieviol;
static int isr_mark_gie = -1;
static uint64_t gie_off_start, gie_off_max;
static u16 gie_off_max_pc;
static int gie_was_on = 0;
static FILE *trace_f;

static void do_exit(int code);
static int mpy_check = 0; /* --mpy-check (CPUX) */
static void mpy_check_summary(void);

/* ------------------------------------------------------------------------ */
/* Memory helpers (raw, no side effects)                                    */

static ALWAYS_INLINE u16 rd16raw(u16 a) {
  u16 v;
  a &= 0xFFFE;
  memcpy(&v, mem + a, 2); /* host is little-endian */
  return v;
}

static void code_inval(u16 a) {
  unsigned w = a >> 1;
  codemap[w] = 0;
  dc[w].op = OP_UNDEC;
  dc[(w - 1) & 0x7FFF].op = OP_UNDEC;
  dc[(w - 2) & 0x7FFF].op = OP_UNDEC;
}

/* ------------------------------------------------------------------------ */
/* Hardware multiplier MPY16 (SLAU049 chapter 7)                            */
/*
 * 0x130 MPY    write OP1, select unsigned multiply
 * 0x132 MPYS   write OP1, select signed multiply
 * 0x134 MAC    write OP1, select unsigned multiply-accumulate
 * 0x136 MACS   write OP1, select signed multiply-accumulate
 * 0x138 OP2    write OP2 -> starts the operation
 * 0x13A RESLO  result low word  (read/write)
 * 0x13C RESHI  result high word (read/write)
 * 0x13E SUMEXT sum extension (read only)
 * Reading any OP1 address returns OP1.  SUMEXT (Table 7-2):
 *   MPY  : always 0000h
 *   MPYS : 0000h if result >= 0, FFFFh if result < 0
 *   MAC  : 0000h no carry from the 32-bit accumulation, 0001h carry
 *   MACS : 0000h if the 32-bit result >= 0, FFFFh if negative (no
 *          saturation, overflow not detected)
 * MAC/MACS: RES = RES + OP1*OP2 using the current RESHI:RESLO.
 * Byte writes to OP1/OP2 load the byte with the upper byte cleared (no sign
 * extension on the MPY16; software must SXT signed byte operands).  Byte
 * writes to RESLO/RESHI modify only that byte.
 */
static void mirror_op1(void) {
  for (int a = 0x130; a <= 0x136; a += 2) {
    mem[a] = mpy_op1;
    mem[a + 1] = mpy_op1 >> 8;
  }
}

static void hwmult_write(u16 a, int bw, u16 sumext_old) {
  if (a < 0x138) {
    mpy_op1 = bw ? mem[a] : rd16raw(a); /* byte write: upper byte cleared */
    mpy_mode = (a - 0x130) >> 1;
    mirror_op1();
  } else if (a < 0x13A) {
    u16 op2 = bw ? mem[0x138] : rd16raw(0x138);
    mem[0x138] = op2;
    mem[0x139] = op2 >> 8;
    u32 res = rd16raw(0x13A) | ((u32)rd16raw(0x13C) << 16);
    u32 p;
    u16 sumext;
    switch (mpy_mode) {
      case 0: /* MPY */
        res = (u32)mpy_op1 * op2;
        sumext = 0;
        break;
      case 1: /* MPYS */
        res = (u32)((int32_t)(s16)mpy_op1 * (int32_t)(s16)op2);
        sumext = (res & 0x80000000u) ? 0xFFFF : 0;
        break;
      case 2: { /* MAC */
        p = (u32)mpy_op1 * op2;
        uint64_t s = (uint64_t)res + p;
        res = (u32)s;
        sumext = (s >> 32) ? 1 : 0;
        break;
      }
      default: /* MACS */
        p = (u32)((int32_t)(s16)mpy_op1 * (int32_t)(s16)op2);
        res = res + p;
        sumext = (res & 0x80000000u) ? 0xFFFF : 0;
        break;
    }
    mem[0x13A] = res;
    mem[0x13B] = res >> 8;
    mem[0x13C] = res >> 16;
    mem[0x13D] = res >> 24;
    mem[0x13E] = sumext;
    mem[0x13F] = sumext >> 8;
  } else if (a >= 0x13E) {
    /* SUMEXT is read-only: restore */
    mem[0x13E] = sumext_old;
    mem[0x13F] = sumext_old >> 8;
  }
  /* RESLO/RESHI writes: plain storage */
}

/* ------------------------------------------------------------------------ */
/* Profiler / ISR checker helpers                                           */

static void prof_dump(void) {
  if (!prof_file) return;
  FILE *f = fopen(prof_file, "a");
  if (!f) { perror(prof_file); return; }
  for (unsigned i = 0; i < prof_n; i++)
    if (prof_hist[i]) fprintf(f, "%x %llu\n", i * 2, (unsigned long long)prof_hist[i]);
  fprintf(f, "END\n");
  fclose(f);
  memset(prof_hist, 0, prof_n * sizeof(uint64_t));
}

static ALWAYS_INLINE int inrange(u16 pc) { return pc >= rng_lo && pc < rng_hi; }

static void isr_rd(u16 a, int n, u16 ipc) {
  if (!inrange(ipc)) return;
  if (trace_f) fprintf(trace_f, "M R %x\n", a);
  for (int i = 0; i < n; i++) {
    u16 b = a + i;
    if (!shvalid[b]) {
      if (isr_rdviol < 2000)
        fprintf(stderr, "RDVIOL pc=0x%x addr=0x%x sp=0x%x\n", ipc, b, R[1]);
      isr_rdviol++;
    }
  }
}

static void isr_wr(u16 a, int n, u16 ipc) {
  u16 sp = R[1];
  /* an interrupt can hit this data at the next boundary iff GIE is set now
   * (the boundary before this instruction does not matter: an interrupt
   * accepted there happens before the store) */
  int intr = (R[2] & SR_GIE) != 0;
  int rng = inrange(ipc);
  if (rng && trace_f) fprintf(trace_f, "M W %x\n", a);
  for (int i = 0; i < n; i++) {
    u16 b = a + i;
    int below = b < sp && (u32)b + isr_depth >= sp;
    shvalid[b] = !(below && intr);
    if (below && intr && b >= 0x200 && rng) {
      if (isr_wrviol < 2000)
        fprintf(stderr, "ISRVIOL pc=0x%x addr=0x%x sp=0x%x\n", ipc, b, sp);
      isr_wrviol++;
    }
  }
}

static void isr_prestep(u16 ipc, uint64_t cyc) {
  int gie = (R[2] & SR_GIE) ? 1 : 0;
  int intr = gie | isr_gie_prev;
  isr_gie_prev = gie;
  isr_intr_now = intr;
  if (trace_f && inrange(ipc))
    fprintf(trace_f, "%x %x %x %x %x %x\n", ipc, R[1], R[12], R[13], R[14], R[15]);
  if (intr) {
    u16 sp = R[1];
    if (sp != last_inv_sp) {
      for (unsigned i = 1; i <= isr_depth; i++) shvalid[(u16)(sp - i)] = 0;
      last_inv_sp = sp;
    }
  } else {
    last_inv_sp = 0x20000;
  }
  /* longest GIE-off stretch (cycles) inside the checked range */
  if (gie) {
    if (!gie_was_on) {
      uint64_t len = cyc - gie_off_start;
      if (gie_off_start && len > gie_off_max && inrange(ipc)) {
        gie_off_max = len;
        gie_off_max_pc = ipc;
      }
      gie_was_on = 1;
    }
  } else if (gie_was_on) {
    gie_was_on = 0;
    gie_off_start = cyc;
  }
}

/* ------------------------------------------------------------------------ */
/* I/O                                                                      */

static void marker_start(void) {
  cyc_latch = g_cycles;
  if (mode_prof) prof_on = 1;
  if (mode_isr) isr_mark_gie = (R[2] & SR_GIE) ? 1 : 0;
}

static void marker_stop(u16 ipc) {
  unsigned long long d = (unsigned long long)(g_cycles - cyc_latch);
  fflush(stdout);
  if (opt_raw_markers) {
    printf("%llu", d);
    fflush(stdout);
  } else {
    fprintf(stderr, "@cycles %llu\n", d);
  }
  if (mode_prof) {
    prof_on = 0;
    prof_dump();
  }
  if (mode_isr && isr_mark_gie >= 0 && isr_mark_gie != ((R[2] & SR_GIE) ? 1 : 0)) {
    fprintf(stderr, "GIEVIOL pc=0x%x GIE at start marker=%d, at stop marker=%d\n", ipc,
            isr_mark_gie, !isr_mark_gie);
    isr_gieviol++;
  }
}

/* Called after a write that touched 0x0100..0x01FF has been stored in mem[].
 * 'a' is the (aligned for word) address, bw = byte write. */
static int mpy_classic32 = 0; /* classic core with --mpy=32 (F4xx MPY32 at 0x130) */
static void mpy_write(u32 off, int bw, u32 ipc);
static void io_write(u16 a, int bw, u16 ipc, u16 sumext_old) {
  if (mpy_classic32 && a >= 0x130 && a < 0x160) {
    mpy_write(a - 0x130, bw, ipc);
    return;
  }
  if (a >= 0x130 && a < 0x140) {
    if (opt_hwmult) hwmult_write(a, bw, sumext_old);
    return;
  }
  /* magic ports: a word write to 0x1F0 hits 0x1F0 and 0x1F1 */
  for (int i = 0; i < (bw ? 1 : 2); i++) {
    u16 p = a + i;
    switch (p) {
      case 0x1F0: marker_start(); break;
      case 0x1F1: marker_stop(ipc); break;
      case 0x1F2: putchar(mem[p]); break;
      case 0x1FF: do_exit(mem[p]); break;
      default: break;
    }
  }
}

/* TI CIO (C I/O) protocol, buffer __CIOBUF__:
 *   +0  u16 data length   +2 u8 command   +3..+10 parameters   +11 data
 * The response overwrites: +0 u16 length, +2.. parameters, +10 data.
 * Commands: F0 open F1 close F2 read F3 write F4 lseek F5 unlink F6 getenv
 * F7 rename F8 gettime F9 getclk. */
static void do_cio(void) {
  u16 b = cio_buf;
  unsigned cmd = mem[(u16)(b + 2)];
  u16 p0 = mem[(u16)(b + 3)] | (mem[(u16)(b + 4)] << 8);
  u16 p1 = mem[(u16)(b + 5)] | (mem[(u16)(b + 6)] << 8);
  int ret = -1;
  if (cmd == 0xF3) { /* write(fd=p0, data, count=p1) */
    FILE *f = (p0 == 2) ? stderr : stdout;
    for (unsigned i = 0; i < p1; i++) fputc(mem[(u16)(b + 11 + i)], f);
    if (f == stderr) fflush(stdout);
    ret = p1;
  } else if (cmd == 0xF2) {
    ret = 0; /* read: EOF */
  } else if (cmd == 0xF1) {
    ret = 0; /* close */
  }
  mem[b] = 0;
  mem[(u16)(b + 1)] = 0;
  mem[(u16)(b + 2)] = ret;
  mem[(u16)(b + 3)] = ret >> 8;
}

/* GNU sim syscall: CALL #(0x180 + n) */
static void do_syscall(unsigned n) {
  switch (n) {
    case 1: do_exit(R[12] & 0xFF); break;
    case 5: { /* write(fd, buf, len) */
      FILE *f = (R[12] == 2) ? stderr : stdout;
      for (unsigned i = 0; i < R[14]; i++) fputc(mem[(u16)(R[13] + i)], f);
      R[12] = R[14];
      break;
    }
    case 4: R[12] = 0; break; /* read -> EOF */
    case 3: R[12] = 0; break; /* close */
    default: R[12] = 0xFFFF; break;
  }
}

/* ------------------------------------------------------------------------ */
/* Decoder                                                                  */

/* Timing categories */
enum { C_REG = 0, C_IND, C_INC, C_IMM, C_IDX };

/* Table 3-15: [src category][dst: 0 = Rm, 1 = PC, 2 = memory] */
static const u8 cyc_f1[5][3] = {
    /* Rn    */ {1, 2, 4},
    /* @Rn   */ {2, 2, 5},
    /* @Rn+  */ {2, 3, 5},
    /* #N    */ {2, 3, 5},
    /* x(Rn), EDE, &EDE */ {3, 3, 6},
};
/* Table 3-14: [op3: RRC,SWPB,RRA,SXT,PUSH,CALL][category] */
static const u8 cyc_f2[6][5] = {
    /*        Rn @Rn @Rn+ #N X */
    /* RRC  */ {1, 3, 3, 3, 4},
    /* SWPB */ {1, 3, 3, 3, 4},
    /* RRA  */ {1, 3, 3, 3, 4},
    /* SXT  */ {1, 3, 3, 3, 4},
    /* PUSH */ {3, 4, 5, 4, 5},
    /* CALL */ {4, 4, 5, 5, 5},
};

/* Decode a source / single operand.  fmt2: operand of a format-II
 * instruction (#N via @PC+ becomes an absolute reference to the extension
 * word so that read-modify-write instructions behave like the hardware). */
static int dec_src(int reg, int as, int bw, u16 ipc, u16 *ext, u8 *mode, u16 *x, int fmt2) {
  u16 mask = bw ? 0xFF : 0xFFFF;
  if (reg == 3) { /* constant generator CG2 */
    static const u16 cg3[4] = {0, 1, 2, 0xFFFF};
    *mode = S_IMM;
    *x = cg3[as] & mask;
    return C_REG;
  }
  if (reg == 2 && as >= 2) { /* CG1: #4, #8 */
    *mode = S_IMM;
    *x = (as == 2) ? 4 : 8;
    return C_REG;
  }
  switch (as) {
    case 0:
      *mode = S_REG;
      return C_REG;
    case 1: {
      u16 xw = rd16raw(*ext);
      if (reg == 2) { /* &ADDR */
        *mode = S_ABS;
        *x = xw;
      } else if (reg == 0) { /* symbolic: X + address of the ext word */
        *mode = S_ABS;
        *x = xw + *ext;
      } else {
        *mode = S_IDX;
        *x = xw;
      }
      *ext += 2;
      return C_IDX;
    }
    case 2:
      if (reg == 0) { /* @PC: word following the opcode */
        *mode = S_ABS;
        *x = ipc + 2;
      } else {
        *mode = S_IND;
      }
      return C_IND;
    default:
      if (reg == 0) { /* #N */
        if (fmt2) {
          *mode = S_ABS;
          *x = *ext;
        } else {
          *mode = S_IMM;
          *x = rd16raw(*ext) & mask;
        }
        *ext += 2;
        return C_IMM;
      }
      *mode = S_INC;
      return C_INC;
  }
}

static void decode(u16 pc) {
  insn_t *d = &dc[pc >> 1];
  u16 w = rd16raw(pc);
  u16 ext = pc + 2;
  memset(d, 0, sizeof(*d));
  if (w >= 0x4000) { /* Format I */
    int opc = w >> 12, sreg = (w >> 8) & 15, ad = (w >> 7) & 1, bw = (w >> 6) & 1;
    int as = (w >> 4) & 3, dreg = w & 15;
    int sc = dec_src(sreg, as, bw, pc, &ext, &d->smode, &d->sx, 0);
    int dcat;
    d->sreg = sreg;
    d->dreg = dreg;
    if (!ad) {
      d->dmode = D_REG;
      dcat = (dreg == 0) ? 1 : 0;
    } else {
      u16 xw = rd16raw(ext);
      if (dreg == 0) {
        d->dmode = D_ABS;
        d->dx = xw + ext; /* symbolic */
      } else if (dreg == 2 || dreg == 3) {
        d->dmode = D_ABS; /* &ADDR (R3 indexed: R3 reads as 0) */
        d->dx = xw;
      } else {
        d->dmode = D_IDX;
        d->dx = xw;
      }
      ext += 2;
      dcat = 2;
    }
    d->op = F1(opc, bw);
    d->cyc = cyc_f1[sc][dcat];
  } else if (w >= 0x2000) { /* jumps */
    int cond = (w >> 10) & 7;
    int off = w & 0x3FF;
    if (off & 0x200) off -= 0x400;
    d->sx = pc + 2 + 2 * off;
    d->op = (w == 0x3FFF) ? OP_JMPSELF : OPJ_BASE + cond;
    d->cyc = 2;
  } else if (w >= 0x1000 && w < 0x1380) { /* Format II */
    int op3 = (w >> 7) & 7, bw = (w >> 6) & 1, as = (w >> 4) & 3, reg = w & 15;
    if (op3 == 6) { /* RETI */
      d->op = F2(6, 0);
      d->cyc = 5;
    } else {
      int sc = dec_src(reg, as, bw, pc, &ext, &d->smode, &d->sx, 1);
      if (op3 == 1 || op3 == 3 || op3 == 5) bw = 0; /* SWPB, SXT, CALL: word only */
      d->sreg = reg;
      d->op = F2(op3, bw);
      d->cyc = cyc_f2[op3][sc];
    }
  } else {
    d->op = OP_ILL;
    d->cyc = 1;
  }
  d->len = ext - pc;
  for (u16 a = pc; a != ext; a += 2) codemap[a >> 1] = 1;
  if (cio_valid && opt_sys && pc == cio_bp) d->hook = 1;
}

/* ------------------------------------------------------------------------ */
/* Register write with special registers                                    */

static ALWAYS_INLINE void wreg_special(int r, u16 v) {
  switch (r) {
    case 0: R[0] = v & 0xFFFE; break;
    case 1: R[1] = v & 0xFFFE; break;
    case 2: R[2] = v; break;
    default: break; /* R3: writes ignored */
  }
}

/* ALU for format I; opc and bw are compile-time constants after inlining.
 * Updates SR flags.  Returns the result (masked to 8 bits for byte ops). */
static ALWAYS_INLINE u16 alu(int opc, int bw, u16 s, u16 dv) {
  const u32 mask = bw ? 0xFF : 0xFFFF;
  const int sh = bw ? 7 : 15;
  u16 sr = R[2];
  u32 t;
  u16 r;
  switch (opc) {
    case 4: return s; /* MOV */
    case 5: t = (u32)dv + s; break;               /* ADD */
    case 6: t = (u32)dv + s + (sr & SR_C); break; /* ADDC */
    case 7: s = ~s & mask; t = (u32)dv + s + (sr & SR_C); break; /* SUBC */
    case 8:
    case 9: s = ~s & mask; t = (u32)dv + s + 1; break; /* SUB, CMP */
    case 10: { /* DADD: per-nibble BCD add, V cleared (undefined in SLAU049) */
      u32 c = sr & SR_C;
      r = 0;
      for (int i = 0; i < (bw ? 8 : 16); i += 4) {
        u32 n = ((dv >> i) & 15) + ((s >> i) & 15) + c;
        if (n >= 10) { n = (n - 10) & 15; c = 1; } else c = 0;
        r |= n << i;
      }
      R[2] = (sr & ~(SR_C | SR_Z | SR_N | SR_V)) | c | (r ? 0 : SR_Z) | (((r >> sh) & 1) << 2);
      return r;
    }
    case 11: /* BIT */
    case 15: /* AND */
      r = dv & s;
      R[2] = (sr & ~(SR_C | SR_Z | SR_N | SR_V)) | (r ? SR_C : SR_Z) | (((r >> sh) & 1) << 2);
      return r;
    case 12: return dv & ~s; /* BIC */
    case 13: return dv | s;  /* BIS */
    default: /* 14: XOR */
      r = dv ^ s;
      R[2] = (sr & ~(SR_C | SR_Z | SR_N | SR_V)) | (r ? SR_C : SR_Z) | (((r >> sh) & 1) << 2) |
             ((((s & dv) >> sh) & 1) << 8);
      return r;
  }
  r = t & mask;
  R[2] = (sr & ~(SR_C | SR_Z | SR_N | SR_V)) | ((t >> (sh + 1)) & 1) | (r ? 0 : SR_Z) |
         (((r >> sh) & 1) << 2) | ((((~(dv ^ s) & (dv ^ r)) >> sh) & 1) << 8);
  return r;
}

/* ------------------------------------------------------------------------ */
/* Interpreter loops                                                        */

#define MODE 0
#define RUN_FN run_plain
#include "msp430sim_core.inc"
#undef MODE
#undef RUN_FN

#define MODE 1
#define RUN_FN run_prof
#include "msp430sim_core.inc"
#undef MODE
#undef RUN_FN

#define MODE 2
#define RUN_FN run_isr
#include "msp430sim_core.inc"
#undef MODE
#undef RUN_FN

/* ------------------------------------------------------------------------ */
/* Exit / stats                                                             */

static void do_exit(int code) {
  fflush(stdout);
  if (mode_prof && getenv("MSP_PROF_ALL")) prof_dump();
  if (mode_isr) {
    fprintf(stderr,
            "ISR check: %lu RDVIOL, %lu ISRVIOL, %lu GIEVIOL; longest GIE-off stretch in range: "
            "%llu cycles (ending at pc=0x%x)\n",
            isr_rdviol, isr_wrviol, isr_gieviol, (unsigned long long)gie_off_max, gie_off_max_pc);
  }
  if (mpy_check) mpy_check_summary();
  if (opt_stats) {
    struct timespec t1;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double s = (t1.tv_sec - t_start.tv_sec) + 1e-9 * (t1.tv_nsec - t_start.tv_nsec);
    fprintf(stderr, "[msp430sim] exit %d: %llu cycles, %llu instructions, %.3f s, %.1f MIPS\n",
            code, (unsigned long long)g_cycles, (unsigned long long)g_insns, s,
            s > 0 ? g_insns / s / 1e6 : 0.0);
  }
  if (trace_f) fclose(trace_f);
  exit(code);
}

/* ------------------------------------------------------------------------ */
/* ELF loader                                                               */

static u32 le32(const u8 *p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((u32)p[3] << 24); }
static u16 le16(const u8 *p) { return p[0] | (p[1] << 8); }

/* Read the whole ELF file (exits on errors) */
static u8 *read_elf_file(const char *fn, long *psz) {
  FILE *f = fopen(fn, "rb");
  if (!f) { perror(fn); exit(126); }
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  u8 *b = malloc(sz + 16);
  if (fread(b, 1, sz, f) != (size_t)sz) { perror("read"); exit(126); }
  fclose(f);
  if (sz < 52 || memcmp(b, "\177ELF", 4) || b[4] != 1 || b[5] != 1) {
    fprintf(stderr, "%s: not a 32-bit little-endian ELF file\n", fn);
    exit(126);
  }
  if (le16(b + 18) != 105) fprintf(stderr, "warning: e_machine %d is not MSP430\n", le16(b + 18));
  *psz = sz;
  return b;
}

/* Classic (64 KB) loader */
static u16 load_elf(u8 *b, long sz, const char *fn) {
  u32 entry = le32(b + 24), phoff = le32(b + 28), shoff = le32(b + 32);
  unsigned phentsize = le16(b + 42), phnum = le16(b + 44);
  unsigned shentsize = le16(b + 46), shnum = le16(b + 48);
  for (unsigned i = 0; i < phnum; i++) {
    const u8 *ph = b + phoff + i * phentsize;
    if (le32(ph) != 1) continue; /* PT_LOAD */
    u32 off = le32(ph + 4), paddr = le32(ph + 12), filesz = le32(ph + 16);
    if (!filesz) continue;
    if (paddr + filesz > 0x10000 || off + filesz > (u32)sz) {
      fprintf(stderr, "%s: segment at 0x%x size 0x%x does not fit the 64K address space\n", fn,
              paddr, filesz);
      exit(126);
    }
    memcpy(mem + paddr, b + off, filesz);
  }
  /* symbols for CIO */
  for (unsigned i = 0; shoff && i < shnum; i++) {
    const u8 *sh = b + shoff + i * shentsize;
    if (le32(sh + 4) != 2) continue; /* SHT_SYMTAB */
    u32 symoff = le32(sh + 16), symsz = le32(sh + 20), link = le32(sh + 24);
    u32 entsz = le32(sh + 36);
    const u8 *strsh = b + shoff + link * shentsize;
    const char *str = (const char *)b + le32(strsh + 16);
    int have_bp = 0, have_buf = 0;
    for (u32 o = 0; entsz && o + entsz <= symsz; o += entsz) {
      const u8 *s = b + symoff + o;
      const char *name = str + le32(s);
      if (!strcmp(name, "C$$IO$$")) { cio_bp = le32(s + 4); have_bp = 1; }
      if (!strcmp(name, "__CIOBUF__")) { cio_buf = le32(s + 4); have_buf = 1; }
    }
    cio_valid = have_bp && have_buf;
  }
  u16 rv = rd16raw(0xFFFE);
  if (rv == 0 || rv == 0xFFFF) rv = entry;
  return rv;
}

/* ------------------------------------------------------------------------ */
/* MSP430X (CPUX) support                                                   */

#include "msp430x.inc"

static void mpy_check_summary(void) {
  fprintf(stderr, "MPY check: %lu early result read(s), %lu write(s) before the result was complete\n",
          mpy_early_reads, mpy_early_writes);
}

/* ------------------------------------------------------------------------ */

static void usage(void) {
  fprintf(stderr,
          "usage: msp430sim [-p] [-i] [-n] [-r] [-s] [-S] [-x|-X1|-X2|--classic]\n"
          "                 [--mpy=none|16|32] [--mpy-base=ADDR] [--mpy-check] prog.elf [cycle_limit]\n"
          "  -p profile (MSP_PROF=file)  -i ISR-safety check  -n no hw multiplier\n"
          "  -r raw AVR-style marker output on stdout  -s stats  -S no syscall/CIO emulation\n"
          "  -x CPUX (MSP430X), CPUXv2 timing (default for MSP430X ELFs)  -X1 CPUXv1 (SLAU144)\n"
          "     timing  -X2 CPUXv2 (SLAU208) timing  --classic force the classic MSP430 CPU\n"
          "  --mpy=none|16|32 hardware multiplier (default: classic and CPUXv1 16, CPUXv2 32)\n"
          "  --mpy-base=ADDR multiplier base (default 0x130; MPY32 on CPUXv2 0x4C0)\n"
          "  --mpy-check warn about MPY32 result reads before the result is ready (CPUX)\n");
  exit(126);
}

int main(int argc, char **argv) {
  const char *fn = NULL;
  int npos = 0;
  int force_cpux = 0, force_classic = 0;
  for (int ai = 1; ai < argc; ai++) {
    if (!strncmp(argv[ai], "--", 2)) {
      const char *o = argv[ai] + 2;
      if (!strcmp(o, "classic")) force_classic = 1;
      else if (!strncmp(o, "cpux=", 5)) force_cpux = atoi(o + 5) == 1 ? 1 : 2;
      else if (!strcmp(o, "mpy=none")) mpy_kind = 0;
      else if (!strcmp(o, "mpy=16")) mpy_kind = 16;
      else if (!strcmp(o, "mpy=32")) mpy_kind = 32;
      else if (!strncmp(o, "mpy-base=", 9)) mpy_base = strtoul(o + 9, NULL, 0);
      else if (!strcmp(o, "mpy-check")) mpy_check = 1;
      else usage();
      continue;
    }
    if (!strcmp(argv[ai], "-X1") || !strcmp(argv[ai], "-X2")) {
      force_cpux = argv[ai][2] - '0';
      continue;
    }
    if (argv[ai][0] == '-' && argv[ai][1]) {
      for (const char *p = argv[ai] + 1; *p; p++) {
        switch (*p) {
          case 'p': mode_prof = 1; break;
          case 'i': mode_isr = 1; break;
          case 'n': opt_hwmult = 0; break;
          case 'r': opt_raw_markers = 1; break;
          case 's': opt_stats = 1; break;
          case 'S': opt_sys = 0; break;
          case 'x': if (!force_cpux) force_cpux = 2; break;
          default: usage();
        }
      }
    } else if (npos == 0) {
      fn = argv[ai];
      npos++;
    } else if (npos == 1) {
      g_limit = strtoull(argv[ai], NULL, 0);
      npos++;
    } else {
      usage();
    }
  }
  if (!fn) usage();
  const char *e;
  if ((e = getenv("MSP_PROF")) && *e) { mode_prof = 1; prof_file = e; }
  if ((e = getenv("MSP_ISR")) && *e && strcmp(e, "0")) mode_isr = 1;
  if ((e = getenv("MSP_NOHWMULT")) && *e && strcmp(e, "0")) opt_hwmult = 0;
  if ((e = getenv("MSP_STATS")) && *e && strcmp(e, "0")) opt_stats = 1;
  if (mode_prof && !prof_file) prof_file = "msp_prof.txt";

  memset(shvalid, 1, sizeof(shvalid));
  if ((e = getenv("TRACE"))) trace_f = fopen(e, "w");
  if ((e = getenv("ISR_LO"))) rng_lo = strtoul(e, NULL, 0);
  if ((e = getenv("ISR_HI"))) rng_hi = strtoul(e, NULL, 0);
  if ((e = getenv("ISR_DEPTH"))) isr_depth = strtoul(e, NULL, 0);

  long esz;
  u8 *eb = read_elf_file(fn, &esz);
  int code_model, data_model;
  int is_x = elf_detect_cpux(eb, esz, &code_model, &data_model);
  if (mpy_kind == 0) opt_hwmult = 0;
  if (!force_classic && (force_cpux || is_x)) {
    cpux_ver = force_cpux ? force_cpux : 2;
    prof_n = 0x80000;
    prof_hist = calloc(prof_n, sizeof(uint64_t));
    cpux_run(eb, esz, fn); /* does not return */
  }
  R[0] = load_elf(eb, esz, fn);
  free(eb);
  if (mpy_kind == 32) { /* classic core with an F4xx-style MPY32 */
    mpy_classic32 = 1;
    if (!mpy_base) mpy_base = 0x130;
    if (mpy_base != 0x130) { fprintf(stderr, "classic core: MPY32 only at 0x130\n"); exit(126); }
    mpy_init();
  }
  if (mode_isr && (e = getenv("ISR_GIE")) && strcmp(e, "0")) R[2] = SR_GIE;
  if (opt_hwmult && !mpy_classic32) {
    /* reset values: all multiplier registers 0 */
    memset(mem + 0x130, 0, 16);
  }
  prof_hist = calloc(0x8000, sizeof(uint64_t));
  if (mode_prof && getenv("MSP_PROF_ALL")) prof_on = 1;
  clock_gettime(CLOCK_MONOTONIC, &t_start);

  if (mode_isr) run_isr();
  else if (mode_prof) run_prof();
  else run_plain();

  fflush(stdout);
  fprintf(stderr, "\nSimulation hit cycle limit (%llu)\n", (unsigned long long)g_limit);
  do_exit(124);
  return 124;
}
