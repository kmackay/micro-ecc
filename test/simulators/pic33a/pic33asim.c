/*
 * pic33asim - fast cycle-accurate instruction-set simulator for the dsPIC33A (32-bit DSC core,
 * instruction set cpu_p33a_isa_v1: dsPIC33AK128MC106, dsPIC33AK512MPS512, ...).
 *
 * Loads an XC-DSC .elf (or .hex), runs from the reset vector until the function done() (symbol
 * _done) is reached and prints "result=.. expected=.. cycles=..".  See README.md.
 *
 * Model summary:
 *  - 24-bit unified address space: SFRs 0x0000-0x3FFF, RAM from 0x4000, flash at 0x800000 (read with
 *    ordinary data reads: const data needs no PSV), config 0x7Fxxxx, high SFRs 0x7A0000...
 *  - W0-W15, SR, accumulators are not memory mapped.  Instructions are 32-bit (4-aligned) or 16-bit
 *    (paired in a 32-bit word); two-word (64-bit) MOV.L #lit32, BFEXT/BFINS f, BFINS #lit.
 *  - timing: per-instruction cycle counts of the PRM (DS70005540C), RAW pointer stalls, program flow
 *    timings of PRM Table 2-2 ("cache hit" column with static branch prediction) by default, or the
 *    timings of MPLAB's simulator with --mdb-compat (see README.md).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "p33a_devices.h"

#ifndef DIVFL_SCALE
#define DIVFL_SCALE 4294967296LL
#endif
#define LIKELY(x) __builtin_expect(!!(x), 1)
#define UNLIKELY(x) __builtin_expect(!!(x), 0)

/* ------------------------------------------------------------------------------------------ */
/* instruction representation                                                                  */

enum { SZ_B, SZ_BZ, SZ_W, SZ_L };
static const int size_bytes[4] = {1, 1, 2, 4};
static const uint32_t size_mask[4] = {0xFF, 0xFF, 0xFFFF, 0xFFFFFFFFu};
static const int size_bits[4] = {8, 8, 16, 32};
enum { M_DIR, M_IND, M_POSTDEC, M_POSTINC, M_PREDEC, M_PREINC, M_SR, M_OFF };

#define OPLIST \
  X(ILL) X(BRK) X(UNPROG) X(NEOP) X(NOP) X(ALU) X(ALUL7) X(ALUL16) X(ALUF) X(UNW) X(UNF) X(TSTF) \
  X(SETF) X(CP0F) X(SHL) X(SHM) X(CP) X(CPF) X(BITW) X(BITF) X(BSW) X(BTSTWB) X(BFEXT) X(BFINS) \
  X(BFEXTF) X(BFINSF) X(BFINSL) X(MOV) X(MOVFW) X(MOVWF) X(MOVLOS) X(MOVLOD) X(MOVL) X(MOVS) \
  X(MOVXF) X(MOVR) X(EXCH) X(MOVIF) X(SWAP) X(SE) X(ZE) X(MUL) X(MULL) X(MULF) X(MULACC) X(DIV) \
  X(DIVL) X(BRACC) X(BRA) X(BRAW) X(RCALL) X(RCALLW) X(CALL) X(CALLW) X(GOTO) X(GOTOW) X(RETLW) \
  X(RETURN) X(RETFIE) X(REPEAT) X(REPEATW) X(DTB) X(LNK) X(ULNK) X(PUSHF) X(POPF) X(BREAK) \
  X(RESET) X(PWRSAV) X(DISICTL) X(CTXTSWP) X(FF) X(FLIM) X(ACCLD) X(ACCST) X(SFTACL) X(ACCX) \
  X(DSPMAC) X(ACCOP) X(FPUMOV) X(FPUPUSH) X(FPUCTL) X(FMOV) \
  X(ALU_RRL) X(ALUL7_RRL) X(SHL_RRL) X(CP_RL) X(MOV_RR) X(MOVL_R) X(MOV_PUSH) X(MOV_POP)
#define X(n) OP_##n,
enum { OPLIST NOPS };
#undef X
#define X(n) #n,
static const char *const opnames[NOPS] = {OPLIST};
#undef X

typedef struct {
  uint8_t op, sub, sz, len, kind, cyc, x, x2;
  uint8_t sm, sr, swb, dm, dr, dwb, wbr, dr2, dm2, chk15, stl, pad;
  uint16_t rmask, wmask, smod, dptr;
  int32_t k, k2;
  uint32_t addr;
} ins_t;

#include "pic33asim_decode.inc"

/* ------------------------------------------------------------------------------------------ */
/* state                                                                                       */

#define MEMSZ 0x1000000u
#define A_SPECIAL 1  /* core SFR handled in sfr_read/sfr_write */
#define A_UNINIT 2   /* RAM never written */
#define A_UNIMPL 4   /* unimplemented address */
#define A_FLASH 8    /* program memory (read-only) */
#define A_PROG 16    /* program memory byte loaded from the ELF/HEX file */
#define RDCHK (A_SPECIAL | A_UNINIT | A_UNIMPL)
#define WRCHK (A_SPECIAL | A_UNIMPL | A_FLASH)
#define REP4(x) ((uint32_t)(x) * 0x01010101u)

static uint8_t *mem, *attr;
static uint32_t W[16];
static uint32_t sr;
static __int128 acc[2];        /* 72-bit accumulators, sign-extended */
static uint32_t corcon = 0x20, splim, rcount, modcon;
static int splim_set;
static uint32_t pc;
static uint64_t cyc, icount;
static uint16_t lastwr;        /* W registers written by the previous instruction (stall check) */

#define SR_C 0x0001u
#define SR_Z 0x0002u
#define SR_OV 0x0004u
#define SR_N 0x0008u
#define SR_RA 0x0010u
#define SR_SAB 0x0400u
#define SR_OAB 0x0800u
#define SR_SB 0x1000u
#define SR_SA 0x2000u
#define SR_OB 0x4000u
#define SR_OA 0x8000u
#define CC_IF 0x0001u
#define CC_RND 0x0002u
#define CC_ACCSAT 0x0010u
#define CC_SATDW 0x0020u
#define CC_SATB 0x0040u
#define CC_SATA 0x0080u
#define CC_US 0x1000u

/* device */
static const p33a_device_t *dev;
static uint32_t cbase, cend;   /* executable range (flash) */
static uint32_t ram_begin, ram_end;
static uint32_t a_t1con = 0xFFFFFFFF, a_tmr1 = 0xFFFFFFFF, a_pr1 = 0xFFFFFFFF;
static uint32_t a_ccp1tmr = 0xFFFFFFFF;

/* timer 1 */
static uint64_t t1_base_cyc; static uint32_t t1_base_val, t1con, pr1 = 0xFFFFFFFF;

/* loops */
static uint32_t rep_left;      /* remaining executions of the repeated instruction */
static int rep_first = 1, rep_pending;

/* FPU (control registers only) */
static uint32_t fsr, fcr, freg[32];  /* FPU: only register moves are simulated */

/* errors / warnings */
static int err; static const char *errmsg = ""; static uint32_t errpc;
static uint64_t nrdviol, nunimpl, nwarn_misc;
static int checking;
static uint64_t cyc_limit = 20000000000ULL;
static int mdb_compat;
static uint64_t trace_n;
static int stall_dptr = 1;     /* destination pointers also cause RAW stalls */

static void stop_err(const char *m) { if (!err) { err = 1; errmsg = m; errpc = pc; } }
#define MAXWARN 20
static void warn_rdviol(uint32_t a) {
  if (nrdviol++ < MAXWARN) fprintf(stderr, "warning: read of uninitialised RAM 0x%06X at pc=%06X\n", a, pc);
}
static void warn_unimpl(uint32_t a, int w) {
  if (nunimpl++ < MAXWARN)
    fprintf(stderr, "warning: %s unimplemented address 0x%06X at pc=%06X\n", w ? "write to" : "read of", a, pc);
}
static uint64_t nmisalign;
static void warn_misalign(uint32_t a) {
  if (nmisalign++ < MAXWARN) fprintf(stderr, "warning: misaligned access 0x%06X at pc=%06X (address error trap on hardware)\n", a, pc);
}
static void warn_misc(const char *m) {
  if (nwarn_misc++ < MAXWARN) fprintf(stderr, "warning: %s at pc=%06X\n", m, pc);
}

/* ------------------------------------------------------------------------------------------ */
/* data memory                                                                                 */

static uint64_t cur_cyc;       /* cycle count at the start of the executing instruction */
static uint32_t tmr1_value(void) {
  if (!(t1con & 0x8000)) return t1_base_val;
  static const int ps[4] = {1, 8, 64, 256};
  if (cur_cyc < t1_base_cyc) return t1_base_val;
  uint64_t n = (cur_cyc - t1_base_cyc) / (uint64_t)ps[(t1con >> 4) & 3];
  uint64_t v = (uint64_t)t1_base_val + n;
  if (pr1 && v > pr1) v = pr1 == 0xFFFFFFFFu ? (uint32_t)v : (t1_base_val > pr1 ? (uint32_t)v : (v - t1_base_val) % ((uint64_t)pr1 + 1) + 0);
  return (uint32_t)v;
}
static void tmr1_rebase(uint32_t v) { t1_base_val = v; t1_base_cyc = cur_cyc; }

static uint32_t sfr_read(uint32_t a) {  /* a: 4-aligned */
  if (a == 0x00) return pc;
  if (a == 0x04) return splim;
  if (a == 0x08) return rcount;
  if (a == 0x10) return corcon;
  if (a == 0x14) return modcon;
  if (a == a_tmr1) return tmr1_value();
  if (a == a_t1con) return t1con;
  if (a == a_pr1) return pr1;
  uint32_t v; memcpy(&v, mem + a, 4); return v;
}
static void sfr_write(uint32_t a, uint32_t v) {
  if (a == 0x00) { warn_misc("write to PC SFR ignored"); return; }
  if (a == 0x04) { splim = v & ~3u; splim_set = 1; return; }
  if (a == 0x08) { rcount = v; return; }
  if (a == 0x10) { corcon = v & 0x10F3u; return; }
  if (a == 0x14) { modcon = v; if (v & 0xC000) warn_misc("modulo/bit-reversed addressing (MODCON) not simulated"); return; }
  if (a == a_tmr1) { tmr1_rebase(v); t1_base_cyc += 1; return; }  /* counting resumes 1 cycle after a write (as mdb) */
  if (a == a_t1con) {
    uint32_t cur = tmr1_value(), was_on = t1con & 0x8000;
    t1con = v; tmr1_rebase(cur);
    if (!was_on && (v & 0x8000)) t1_base_cyc += 3;  /* timer starts counting 3 cycles after TON is set (as mdb) */
    return;
  }
  if (a == a_pr1) { uint32_t cur = tmr1_value(); pr1 = v; tmr1_rebase(cur); return; }
  memcpy(mem + a, &v, 4);
}

static uint32_t rd_slow(uint32_t a, int n) {
  if (a >= MEMSZ || a + (uint32_t)n > MEMSZ) { stop_err("address error (read beyond 24-bit space)"); return 0; }
  if (a & (uint32_t)(n - 1)) {
    if (!mdb_compat) { stop_err("address error trap (misaligned read)"); return 0; }
    warn_misalign(a);  /* MPLAB's simulator performs misaligned accesses without a trap */
  }
  uint32_t v = 0;
  int unimpl = 0, uninit = 0;
  for (int i = 0; i < n; i++) {
    uint32_t b = a + (uint32_t)i;
    uint8_t at = attr[b];
    uint8_t byte;
    if (at & A_UNIMPL) { unimpl = 1; byte = 0; }
    else if (at & A_SPECIAL) byte = (uint8_t)(sfr_read(b & ~3u) >> (8 * (b & 3)));
    else { if (at & A_UNINIT) uninit = 1; byte = mem[b]; }
    v |= (uint32_t)byte << (8 * i);
  }
  if (unimpl) warn_unimpl(a, 0);
  if (uninit && checking) warn_rdviol(a);
  return v;
}
static void wr_slow(uint32_t a, int n, uint32_t v) {
  if (a >= MEMSZ || a + (uint32_t)n > MEMSZ) { stop_err("address error (write beyond 24-bit space)"); return; }
  if (a & (uint32_t)(n - 1)) {
    if (!mdb_compat) { stop_err("address error trap (misaligned write)"); return; }
    warn_misalign(a);
    for (int i = 0; i < n; i++) wr_slow(a + (uint32_t)i, 1, v >> (8 * i));
    return;
  }
  if (attr[a] & A_FLASH) { stop_err("write to program memory"); return; }
  if (attr[a] & A_UNIMPL) { warn_unimpl(a, 1); return; }
  if (attr[a] & A_SPECIAL) {
    uint32_t base = a & ~3u, old = sfr_read(base);
    if (n == 4) old = v;
    else {
      uint32_t sh = 8 * (a & 3), m = (n == 1 ? 0xFFu : 0xFFFFu) << sh;
      old = (old & ~m) | ((v << sh) & m);
    }
    sfr_write(base, old);
    return;
  }
  for (int i = 0; i < n; i++) { mem[a + (uint32_t)i] = (uint8_t)(v >> (8 * i)); attr[a + (uint32_t)i] &= (uint8_t)~A_UNINIT; }
}

static inline uint32_t rd8(uint32_t a) {
  if (UNLIKELY(a >= MEMSZ || (attr[a] & RDCHK))) return rd_slow(a, 1);
  return mem[a];
}
static inline uint32_t rd16(uint32_t a) {
  if (UNLIKELY(a >= MEMSZ - 1 || (a & 1))) return rd_slow(a, 2);
  uint16_t at; memcpy(&at, attr + a, 2);
  if (UNLIKELY(at & (uint16_t)REP4(RDCHK))) return rd_slow(a, 2);
  uint16_t v; memcpy(&v, mem + a, 2); return v;
}
static inline uint32_t rd32(uint32_t a) {
  if (UNLIKELY(a >= MEMSZ - 3 || (a & 3))) return rd_slow(a, 4);
  uint32_t at; memcpy(&at, attr + a, 4);
  if (UNLIKELY(at & REP4(RDCHK))) return rd_slow(a, 4);
  uint32_t v; memcpy(&v, mem + a, 4); return v;
}
static inline void wr8(uint32_t a, uint32_t v) {
  if (UNLIKELY(a >= MEMSZ || (attr[a] & WRCHK))) { wr_slow(a, 1, v); return; }
  mem[a] = (uint8_t)v; attr[a] = 0;
}
static inline void wr16(uint32_t a, uint32_t v) {
  if (UNLIKELY(a >= MEMSZ - 1 || (a & 1))) { wr_slow(a, 2, v); return; }
  uint16_t at; memcpy(&at, attr + a, 2);
  if (UNLIKELY(at & (uint16_t)REP4(WRCHK))) { wr_slow(a, 2, v); return; }
  uint16_t x = (uint16_t)v; memcpy(mem + a, &x, 2); at = 0; memcpy(attr + a, &at, 2);
}
static inline void wr32(uint32_t a, uint32_t v) {
  if (UNLIKELY(a >= MEMSZ - 3 || (a & 3))) { wr_slow(a, 4, v); return; }
  uint32_t at; memcpy(&at, attr + a, 4);
  if (UNLIKELY(at & REP4(WRCHK))) { wr_slow(a, 4, v); return; }
  memcpy(mem + a, &v, 4); at = 0; memcpy(attr + a, &at, 4);
}
static inline uint32_t rdsz(uint32_t a, int sz) {
  return sz == SZ_L ? rd32(a) : sz == SZ_W ? rd16(a) : rd8(a);
}
static inline void wrsz(uint32_t a, int sz, uint32_t v) {
  if (sz == SZ_L) wr32(a, v); else if (sz == SZ_W) wr16(a, v); else wr8(a, v);
}
/* debugger-style read without side effects or warnings */
static uint32_t dbg_rd8(uint32_t a) {
  if (a >= MEMSZ) return 0;
  if (attr[a] & A_SPECIAL) return (sfr_read(a & ~3u) >> (8 * (a & 3))) & 0xFF;
  return mem[a];
}

/* ------------------------------------------------------------------------------------------ */
/* effective addresses and operands                                                            */

static inline uint32_t ea_calc(int m, int r, int wb, int n) {
  uint32_t a;
  switch (m) {
    case M_IND: return W[r];
    case M_POSTDEC: a = W[r]; W[r] -= (uint32_t)n; return a;
    case M_POSTINC: a = W[r]; W[r] += (uint32_t)n; return a;
    case M_PREDEC: W[r] -= (uint32_t)n; return W[r];
    case M_PREINC: W[r] += (uint32_t)n; return W[r];
    default: return W[r] + W[wb];  /* M_OFF */
  }
}
static inline uint32_t get_op(int m, int r, int wb, int sz) {
  if (m == M_DIR) return W[r] & size_mask[sz];
  if (m == M_SR) return sr & size_mask[sz];
  return rdsz(ea_calc(m, r, wb, size_bytes[sz]), sz);
}
static void write_sr(uint32_t v, int sz) {
  /* writable: OA OB SA SB, IPL3..0, N OV Z C (RA, OAB, SAB, CTX are not written) */
  uint32_t m = 0xF1EFu & size_mask[sz];
  sr = (sr & ~m) | (v & m);
}
static inline void setreg(int r, int sz, uint32_t v) {
  if (sz == SZ_B) W[r] = (W[r] & ~0xFFu) | (v & 0xFF);
  else W[r] = v & size_mask[sz];
}
static inline void put_op(int m, int r, int wb, int sz, uint32_t v) {
  if (m == M_DIR) { setreg(r, sz, v); return; }
  if (m == M_SR) { write_sr(v, sz); return; }
  wrsz(ea_calc(m, r, wb, size_bytes[sz]), sz, v);
}
#define GET_SRC(d) get_op((d)->sm, (d)->sr, (d)->swb, (d)->sz)
#define PUT_DST(d, v) put_op((d)->dm, (d)->dr, (d)->dwb, (d)->sz, (v))

/* ------------------------------------------------------------------------------------------ */
/* ALU                                                                                         */

static inline void set_nz(uint32_t res, int sz, int sticky) {
  int nb = size_bits[sz];
  res &= size_mask[sz];
  uint32_t f = sr & ~(SR_N | SR_Z);
  if ((res >> (nb - 1)) & 1) f |= SR_N;
  if (sticky) { if (!res && (sr & SR_Z)) f |= SR_Z; }
  else if (!res) f |= SR_Z;
  sr = f;
}
/* a + b + cin with C, OV, N, Z */
static inline uint32_t add_f(uint32_t a, uint32_t b, uint32_t cin, int sz, int sticky) {
  uint32_t m = size_mask[sz]; int nb = size_bits[sz];
  a &= m; b &= m;
  uint64_t r64 = (uint64_t)a + b + cin;
  uint32_t res = (uint32_t)r64 & m;
  uint32_t f = sr & ~(SR_C | SR_OV | SR_N | SR_Z);
  if ((r64 >> nb) & 1) f |= SR_C;
  if ((((~(a ^ b)) & (a ^ res)) >> (nb - 1)) & 1) f |= SR_OV;
  if ((res >> (nb - 1)) & 1) f |= SR_N;
  if (sticky) { if (!res && (sr & SR_Z)) f |= SR_Z; }
  else if (!res) f |= SR_Z;
  sr = f;
  return res;
}
/* 32-bit add with flags (a + b + cin) */
static inline uint32_t add32(uint32_t a, uint32_t b, uint32_t cin, int sticky) {
  uint64_t r64 = (uint64_t)a + b + cin;
  uint32_t res = (uint32_t)r64;
  uint32_t f = (sr & ~(SR_C | SR_OV | SR_N | SR_Z)) | (uint32_t)(r64 >> 32) | ((((~(a ^ b)) & (a ^ res)) >> 31) << 2) | ((res >> 31) << 3);
  if (sticky) { if (!res && (sr & SR_Z)) f |= SR_Z; }
  else if (!res) f |= SR_Z;
  sr = f;
  return res;
}
static inline void nz32(uint32_t r) { sr = (sr & ~(SR_N | SR_Z)) | ((r >> 31) << 3) | (r ? 0 : SR_Z); }
static inline uint32_t alu32(int op, uint32_t a, uint32_t b) {
  uint32_t c = sr & SR_C, r;
  switch (op) {
    case A_ADD: return add32(a, b, 0, 0);
    case A_ADDC: return add32(a, b, c, 1);
    case A_SUB: return add32(a, ~b, 1, 0);
    case A_SUBB: return add32(a, ~b, c, 1);
    case A_SUBR: return add32(b, ~a, 1, 0);
    case A_SUBBR: return add32(b, ~a, c, 1);
    case A_AND: case A_AND1: r = a & b; break;
    case A_IOR: r = a | b; break;
    default: r = a ^ b; break;
  }
  nz32(r);
  return r;
}
static inline uint32_t alu2(int op, uint32_t a, uint32_t b, int sz) {
  uint32_t c = sr & SR_C, r;
  switch (op) {
    case A_ADD: return add_f(a, b, 0, sz, 0);
    case A_ADDC: return add_f(a, b, c, sz, 1);
    case A_SUB: return add_f(a, ~b, 1, sz, 0);
    case A_SUBB: return add_f(a, ~b, c, sz, 1);
    case A_SUBR: return add_f(b, ~a, 1, sz, 0);
    case A_SUBBR: return add_f(b, ~a, c, sz, 1);
    case A_AND: case A_AND1: r = a & b; break;
    case A_IOR: r = a | b; break;
    default: r = a ^ b; break;
  }
  r &= size_mask[sz];
  set_nz(r, sz, 0);
  return r;
}
static inline uint32_t alu1(int op, uint32_t v, int sz) {
  uint32_t m = size_mask[sz]; int nb = size_bits[sz];
  uint32_t c = sr & SR_C, r, msb = (v >> (nb - 1)) & 1;
  v &= m;
  switch (op) {
    case U_ASR: r = (v >> 1) | (msb << (nb - 1)); sr = (sr & ~SR_C) | (v & 1); break;
    case U_LSR: r = v >> 1; sr = (sr & ~SR_C) | (v & 1); break;
    case U_SL: r = (v << 1) & m; sr = (sr & ~SR_C) | msb; break;
    case U_RLC: r = ((v << 1) | c) & m; sr = (sr & ~SR_C) | msb; break;
    case U_RLNC: r = ((v << 1) | msb) & m; break;
    case U_RRC: r = (v >> 1) | (c << (nb - 1)); sr = (sr & ~SR_C) | (v & 1); break;
    case U_RRNC: r = (v >> 1) | ((v & 1) << (nb - 1)); break;
    case U_COM: r = ~v & m; break;
    case U_NEG: return add_f(0, ~v, 1, sz, 0);
    case U_INC: return add_f(v, 1, 0, sz, 0);
    case U_INC2: return add_f(v, 2, 0, sz, 0);
    case U_DEC: return add_f(v, ~1u, 1, sz, 0);
    default: return add_f(v, ~2u, 1, sz, 0);  /* U_DEC2 */
  }
  set_nz(r, sz, 0);
  return r;
}
/* multi-bit shifts (ASR/LSR/SL by literal or Wb): N, Z */
static inline uint32_t shift_n(int op, uint32_t v, uint32_t n, int sz) {
  int nb = size_bits[sz]; uint32_t m = size_mask[sz], r;
  v &= m;
  if (op == U_SL) r = n >= (uint32_t)nb ? 0 : (v << n) & m;
  else if (op == U_LSR) r = n >= (uint32_t)nb ? 0 : v >> n;
  else {
    int32_t s = (int32_t)(v << (32 - nb)) >> (32 - nb);
    r = (uint32_t)(s >> (n >= (uint32_t)nb ? nb - 1 : (int)n)) & m;
  }
  set_nz(r, sz, 0);
  return r;
}

/* shift count from Wb: Wb[15:0] (PRM); MPLAB's simulator uses all of Wb for ASR and Wb[5:0] for
   LSR/SL */
static inline uint32_t shcnt_wb(int op, uint32_t wb) {
  if (!mdb_compat) return wb & 0xFFFF;
  return op == U_ASR ? wb : wb & 63;
}
static inline int cond_true(int c) {
  uint32_t s = sr;
  int C = s & 1, Z = (s >> 1) & 1, OV = (s >> 2) & 1, N = (s >> 3) & 1;
  switch (c) {
    case CC_C: return C;
    case CC_GE: return !(N ^ OV);
    case CC_GT: return !Z && !(N ^ OV);
    case CC_GTU: return C && !Z;
    case CC_LE: return Z || (N ^ OV);
    case CC_LEU: return !C || Z;
    case CC_LT: return N ^ OV;
    case CC_NC: return !C;
    case CC_NN: return !N;
    case CC_NOV: return !OV;
    case CC_NZ: return !Z;
    case CC_OA: return (s & SR_OA) != 0;
    case CC_OB: return (s & SR_OB) != 0;
    case CC_OV: return OV;
    case CC_SA: return (s & SR_SA) != 0;
    case CC_SB: return (s & SR_SB) != 0;
    case CC_Z: return Z;
    case CC_N: return N;
    default: return 1;
  }
}
/* MOVIF conditions (rrr): Z, C, N, OV, GT, LT, GTU */
static inline int movif_cond(int r) {
  static const uint8_t m[8] = {CC_Z, CC_C, CC_N, CC_OV, CC_GT, CC_LT, CC_GTU, CC_AL};
  return cond_true(m[r & 7]);
}

/* ------------------------------------------------------------------------------------------ */
/* DSP                                                                                         */

#define ACC_MAX72 ((((__int128)1) << 71) - 1)
#define ACC_MIN72 (-(((__int128)1) << 71))
#define ACC_MAX64 ((__int128)INT64_MAX)
#define ACC_MIN64 ((__int128)INT64_MIN)
static inline __int128 sext72(__int128 v) {
  unsigned __int128 u = (unsigned __int128)v << 56;
  return (__int128)u >> 56;
}
/* store a new value into accumulator a (0/1) with saturation and status update */
static int acc_noflags;  /* mdb: LAC/LLAC/LUAC/SFTAC don't update OA/SA */
static void acc_set(int a, __int128 v) {
  uint32_t sv = sr;
  uint32_t OAb = a ? SR_OB : SR_OA, SAb = a ? SR_SB : SR_SA;
  int sat = (corcon & (a ? CC_SATB : CC_SATA)) != 0;
  int ovf72 = v > ACC_MAX72 || v < ACC_MIN72;
  if (sat) {
    if (corcon & CC_ACCSAT) { if (ovf72) { v = v < 0 ? ACC_MIN72 : ACC_MAX72; sr |= SAb; } }
    else if (v > ACC_MAX64 || v < ACC_MIN64) { v = v < 0 ? ACC_MIN64 : ACC_MAX64; sr |= SAb; }
  } else {
    if (ovf72) sr |= SAb;
    v = sext72(v);
  }
  acc[a] = v;
  if (v > ACC_MAX64 || v < ACC_MIN64) sr |= OAb; else sr &= ~OAb;
  if (mdb_compat) { if (acc_noflags) sr = sv; return; }  /* mdb doesn't maintain OAB/SAB */
  sr = (sr & ~(SR_OAB | SR_SAB)) | ((sr & (SR_OA | SR_OB)) ? SR_OAB : 0) | ((sr & (SR_SA | SR_SB)) ? SR_SAB : 0);
}
static inline __int128 acc_shift(__int128 v, int k) {  /* k > 0: right, k < 0: left */
  if (k > 0) return v >> (k > 100 ? 100 : k);
  if (k < 0) return v * (((__int128)1) << (-k > 80 ? 80 : -k));
  return v;
}
/* rounded ACC[63:32] (or [63:48] for words) per CORCON.RND */
static int64_t acc_round(__int128 v, int word) {
  int sh = word ? 48 : 32;
  __int128 half = ((__int128)1) << (sh - 1);
  __int128 low = v & ((((__int128)1) << sh) - 1);
  __int128 q = v >> sh;
  if (corcon & CC_RND) { if (low >= half) q++; }
  else { if (low > half || (low == half && (q & 1))) q++; }
  return (int64_t)q;
}
/* value to store from an accumulator (SAC/SACR/AWB): data-write saturation per CORCON.SATDW */
static uint32_t acc_store_val(__int128 sv, int word) {
  int64_t q = (int64_t)(sv >> (word ? 48 : 32));
  return (uint32_t)q;  /* (callers pass already shifted/rounded values) */
}
static uint32_t sat_word(int64_t q, int word) {
  if (corcon & CC_SATDW) {
    int64_t mx = word ? 0x7FFF : 0x7FFFFFFF, mn = word ? -0x8000 : -0x7FFFFFFF - 1;
    if (q > mx) q = mx;
    if (q < mn) q = mn;
  }
  return (uint32_t)q & (word ? 0xFFFFu : 0xFFFFFFFFu);
}
static void dsp_awb(int other, int aaa, int word) {
  if (aaa == 7) return;
  uint32_t v = sat_word(acc_round(acc[other], word), word);
  int sz = word ? SZ_W : SZ_L;
  switch (aaa) {
    case 0: case 1: case 2: case 3: setreg(aaa, sz, v); break;
    case 4: setreg(13, sz, v); break;
    case 5: wrsz(W[13], sz, v); W[13] += word ? 2 : 4; break;
    case 6: wrsz(W[15], sz, v); W[15] += word ? 2 : 4; break;
  }
}
/* X/Y prefetch operand: mode III (0 direct, 1 [W], 2 [W]-=k, 3 [W]+=k, 4 [W-=k], 5 [W+=k], 7 [W+W12]) */
static uint32_t dsp_fetch(int mode, int r, int ii, int word) {
  int sz = word ? SZ_W : SZ_L, n = (word ? 2 : 4) * (ii + 1);
  uint32_t a;
  switch (mode) {
    case 0: return W[r] & size_mask[sz];
    case 1: return rdsz(W[r], sz);
    case 2: a = W[r]; W[r] -= (uint32_t)n; return rdsz(a, sz);
    case 3: a = W[r]; W[r] += (uint32_t)n; return rdsz(a, sz);
    case 4: W[r] -= (uint32_t)n; return rdsz(W[r], sz);
    case 5: W[r] += (uint32_t)n; return rdsz(W[r], sz);
    case 7: return rdsz(W[r] + W[12], sz);
    default: return 0;
  }
}
static inline int64_t dsp_ext(uint32_t v, int word, int uns) {
  if (word) return uns ? (int64_t)(uint16_t)v : (int64_t)(int16_t)v;
  return uns ? (int64_t)v : (int64_t)(int32_t)v;
}
/* product aligned to the accumulator: fractional: msw aligned (<<1, at bit 63/62), integer: LSb */
static __int128 dsp_prod(int64_t x, int64_t y, int word) {
  __int128 p = (__int128)x * y;
  if (mdb_compat) p = (int64_t)(uint64_t)p;  /* mdb: the 64-bit product is always sign-extended */
  if (!(corcon & CC_IF)) { p <<= 1; if (word) p <<= 32; }
  return p;
}

/* ------------------------------------------------------------------------------------------ */
/* predecoded program                                                                          */

static ins_t *code;
static uint32_t ncode;
static uint8_t *brk_orig;
static uint32_t done_addr = 0xFFFFFFFF, check_addr = 0xFFFFFFFF;
#define MAXMARK 512
static uint32_t mark_addr[MAXMARK]; static const char *mark_name[MAXMARK]; static int nmark;
static int markregs;
static uint32_t sp_at_check = 0xFFFFFFFF;

static inline int in_code(uint32_t a) { return a >= cbase && a < cend && !(a & 1); }
static inline ins_t *ins_at(uint32_t a) { return &code[(a - cbase) >> 1]; }

static uint32_t mem32(uint32_t a) { uint32_t v; memcpy(&v, mem + a, 4); return v; }
static void decode_at(uint32_t a) {
  ins_t *d = ins_at(a);
  memset(d, 0, sizeof *d);
  if (!(attr[a] & A_PROG) || !(attr[a + 1] & A_PROG)) { d->op = OP_UNPROG; d->len = 2; return; }
  uint32_t w = mem32(a & ~3u);
  if (!(a & 2)) {
    if (w & 0x80000000u) {
      uint32_t w2 = (a + 8 <= cend) ? mem32(a + 4) : 0;
      decode32(d, a, w, ((uint64_t)w << 32) | w2, a + 8 <= cend);
    } else decode16(d, a, w & 0xFFFF);
  } else {
    if (w & 0x80000000u) { d->op = OP_ILL; d->len = 2; return; }  /* 2nd half of a 32-bit opcode */
    decode16(d, a, w >> 16);
  }
  if (d->op != OP_ILL && d->len == 4 && (a & 2)) d->op = OP_ILL;
  d->chk15 = ((d->wmask | d->smod) >> 15) & 1;
  if (d->op == OP_CALL || d->op == OP_RCALL || d->op == OP_CALLW || d->op == OP_RCALLW ||
      d->op == OP_RETURN || d->op == OP_RETLW || d->op == OP_RETFIE || d->op == OP_LNK ||
      d->op == OP_ULNK || d->op == OP_PUSHF || d->op == OP_POPF) d->chk15 = 1;
  /* GOTO/RETURN/RETFIE never cause a stall in the following instruction; CALL/RCALL write W15 */
  if (d->op == OP_RETURN || d->op == OP_RETLW || d->op == OP_RETFIE) d->wmask &= (uint16_t)~(1u << 15);
  if (d->op == OP_RETLW) d->wmask = (uint16_t)(1u << d->dr);
}

/* ------------------------------------------------------------------------------------------ */
/* interpreter                                                                                 */

static void trace(const ins_t *d) {
  int op = d->op == OP_BRK ? brk_orig[(pc - cbase) >> 1] : d->op;
  uint32_t w = mem32(pc & ~3u);
  if (d->len == 2) w = (pc & 2) ? w >> 16 : w & 0xFFFF;
  fprintf(stderr, "%10llu %06X %08X %-8s W0=%08X W1=%08X W2=%08X W3=%08X W4=%08X W5=%08X W14=%08X W15=%08X SR=%04X\n",
          (unsigned long long)cyc, pc, w, opnames[op], W[0], W[1], W[2], W[3], W[4], W[5], W[14], W[15], sr & 0xFFFF);
}

static int handle_brk(uint32_t a) {
  if (a == done_addr) return 1;
  if (a == check_addr) { checking = 1; if (sp_at_check == 0xFFFFFFFF) sp_at_check = W[15]; }
  for (int i = 0; i < nmark; i++)
    if (mark_addr[i] == a) {
      if (markregs) printf("@%s %llu W0=%08X W1=%08X W2=%08X W3=%08X\n", mark_name[i], (unsigned long long)cyc, W[0], W[1], W[2], W[3]);
      else printf("@%s %llu\n", mark_name[i], (unsigned long long)cyc);
    }
  return 0;
}

static inline void push32(uint32_t v) { wr32(W[15], v); W[15] += 4; }
static inline uint32_t pop32(void) { W[15] -= 4; return rd32(W[15]); }

/* Divide (the whole REPEATed sequence; computed in the first iteration).  Quotient/remainder are
   exact for non-overflowing operands.  The flags follow MPLAB's simulator (the PRM only says "per
   algorithm"), fitted on the directed tests:
     DIVS/DIVSL: N = quotient sign, Z = (quotient == 0), C = (remainder < divisor) signed,
                 OV = remainder != 0 and sign(remainder) != sign(quotient), or quotient overflow
     DIVU/DIVUL: N = 0, Z = (remainder == 0), C = (remainder < divisor) compared as signed
                 (32-bit compare for DIVU.l 32/16), OV = 0
     DIVF/DIVFL: N = remainder sign, Z = (remainder == 0), C = LSB of the floored quotient or Z,
                 OV = quotient overflow
   DIVF.w: (Wm[15:0] << 15) / Wn[15:0];  DIVF.l: Wm / (2 * Wn[15:0]), remainder / 2;
   DIVFL: (Wm << 31) / Wn.  (Overflowing divides leave algorithm-dependent garbage in hardware/mdb.) */
static void do_div(const ins_t *d) {
  int m = d->wbr, n = d->sr, m1 = (m + 1) & 15;
  int l32 = d->op == OP_DIVL;               /* 32/32 */
  int nb = l32 ? 32 : 16;
  uint32_t wm = l32 ? 0xFFFFFFFFu : 0xFFFFu, sb = 1u << (nb - 1);
  int64_t a, b, q, r;
  int ov = 0;
  uint32_t f = sr & ~(SR_C | SR_OV | SR_N | SR_Z);
  b = l32 ? (d->sub == 1 ? (int64_t)W[n] : (int64_t)(int32_t)W[n])
          : (d->sub == 1 ? (int64_t)(W[n] & 0xFFFF) : (int64_t)(int16_t)W[n]);
  if (!b) { stop_err("math error trap (divide by zero)"); return; }
  if (d->sub == 2) {  /* fractional */
    __int128 num, den = b, qq, rr;
    if (l32) num = (__int128)(int32_t)W[m] * 2147483648LL;
    else if (d->sz == SZ_W) num = (__int128)(int16_t)W[m] * 32768;
    else { num = (int32_t)W[m]; den = 2 * b; }
    qq = num / den; rr = num % den;
    if (!l32 && d->sz != SZ_W) rr /= 2;
    if (qq > (__int128)(int64_t)(sb - 1) || qq < -(__int128)sb) ov = 1;
    q = (int64_t)qq; r = (int64_t)rr;
    __int128 fl = qq - ((rr != 0 && ((num < 0) != (den < 0))) ? 1 : 0);
    if (((int64_t)fl & 1) || rr == 0) f |= SR_C;
    if ((uint32_t)r & sb) f |= SR_N;
    if (!((uint32_t)r & wm)) f |= SR_Z;
  } else {
    if (d->sub == 1) a = l32 || d->sz == SZ_L ? (int64_t)W[m] : (int64_t)(W[m] & 0xFFFF);
    else a = l32 || d->sz == SZ_L ? (int64_t)(int32_t)W[m] : (int64_t)(int16_t)W[m];
    q = a / b; r = a % b;
    uint32_t qw = (uint32_t)q & wm, rw = (uint32_t)r & wm, bw = (uint32_t)b & wm;
    int32_t rs = (int32_t)(rw << (32 - nb)) >> (32 - nb), bs = (int32_t)(bw << (32 - nb)) >> (32 - nb);
    if (d->sub == 1 && !l32 && d->sz == SZ_L) { if ((int32_t)rw < (int32_t)bw) f |= SR_C; }  /* 32/16 unsigned */
    else if (rs < bs) f |= SR_C;
    if (d->sub == 0) {
      if (q > (int64_t)(sb - 1) || q < -(int64_t)sb) ov = 1;
      if (l32 && q == (int64_t)sb) ov = 0;  /* INT32_MIN / -1 (mdb: OV = 0) */
      if (rw && ((rw & sb) != 0) != ((qw & sb) != 0)) ov = 1;
      if (qw & sb) f |= SR_N;
      if (!qw) f |= SR_Z;
    } else if (!rw) f |= SR_Z;
  }
  W[m] = (uint32_t)q & wm; W[m1] = (uint32_t)r & wm;
  if (ov) f |= SR_OV;
  sr = f;
}

static inline uint32_t bitrev_ea(uint32_t a) { (void)a; return a; }

/* conditional branch timing: datasheet (PRM Table 2-2, cache hit, static prediction: backward =
   taken, forward = not taken; misprediction costs 2 cycles) or MPLAB's simulator (always 1) */
static inline int cbr_cost(int taken, int32_t off) {
  if (mdb_compat) return 0;
  int predicted = off < 0;
  return taken != predicted ? 2 : 0;
}

static inline int set_target(uint32_t t, uint32_t *npc) {
  if (UNLIKELY(!in_code(t))) {
    if (t & 1) stop_err("address error trap (odd branch target)");
    else stop_err("jump outside program flash");
    return 0;
  }
  *npc = t;
  return 1;
}

static uint32_t cur_len;
#ifdef OPSTATS
static uint64_t opstat[NOPS][8][8][4];
static void dump_opstats(void) {
  for (int o = 0; o < NOPS; o++) for (int a = 0; a < 8; a++) for (int b = 0; b < 8; b++) for (int z = 0; z < 4; z++)
    if (opstat[o][a][b][z]) fprintf(stderr, "OPSTAT %12llu %-8s sm=%d dm=%d sz=%d\n", (unsigned long long)opstat[o][a][b][z], opnames[o], a, b, z);
}
#endif
static int step_ret;

/* Execute one instruction (the one at pc). Returns 0 normally, 1 to stop (done). */
static __attribute__((always_inline)) inline int step(const int tracing) {
  ins_t *d = ins_at(pc);
  unsigned op = d->op;
  if (tracing && icount < trace_n) trace(d);
  if (UNLIKELY(op == OP_BRK)) {
    if (handle_brk(pc)) return 1;
    op = brk_orig[(pc - cbase) >> 1];
  }
  icount++;
#ifdef OPSTATS
  opstat[op][d->sm][d->dm][d->sz]++;
#endif
  cur_cyc = cyc;
  if (UNLIKELY(d->rmask & lastwr)) cyc += 1;
  lastwr = d->wmask;
  cyc += d->cyc;
  uint32_t npc = pc + d->len;
  switch (op) {
    case OP_NEOP: case OP_NOP: break;
    case OP_ILL: stop_err("illegal instruction"); return 0;
    case OP_UNPROG: stop_err("execution of unprogrammed flash"); return 0;
    case OP_BREAK: stop_err("BREAK instruction"); return 0;
    case OP_RESET: stop_err("RESET instruction"); return 0;
    case OP_PWRSAV: stop_err("PWRSAV instruction (sleep/idle)"); return 0;

    case OP_ALU_RRL: W[d->dr] = alu32(d->sub, W[d->wbr], W[d->sr]); break;
    case OP_ALUL7_RRL:
      W[d->dr] = alu32(d->sub, W[d->sr], (uint32_t)d->k);
      if (UNLIKELY(d->x2)) sr = (sr & ~SR_OV) | ((sr & SR_C) << 2);  /* mdb: 16-bit ADD #lit5 sets OV = C */
      break;
    case OP_SHL_RRL: {
      uint32_t n = d->x ? (uint32_t)d->k : shcnt_wb(d->sub, W[d->wbr]), v = W[d->sr], r;
      if (d->sub == U_SL) r = n >= 32 ? 0 : v << n;
      else if (d->sub == U_LSR) r = n >= 32 ? 0 : v >> n;
      else r = (uint32_t)((int32_t)v >> (n >= 32 ? 31 : n));
      nz32(r); W[d->dr] = r;
      break;
    }
    case OP_CP_RL: {
      uint32_t a = d->x == 2 ? W[d->sr] : W[d->wbr];
      uint32_t b = d->x >= 2 ? (uint32_t)d->k : W[d->sr];
      if (d->sub == A_SUB) add32(a, ~b, 1, 0); else add32(a, ~b, sr & SR_C, 1);
      break;
    }
    case OP_MOV_RR: W[d->dr] = W[d->sr]; break;
    case OP_MOVL_R: W[d->dr] = (uint32_t)d->k; break;
    case OP_MOV_PUSH: { uint32_t a = W[d->dr]; W[d->dr] = a + 4; wr32(a, W[d->sr]); break; }
    case OP_MOV_POP: { uint32_t a = W[d->sr] - 4; W[d->sr] = a; W[d->dr] = rd32(a); break; }
    case OP_ALU: {
      uint32_t a = W[d->wbr] & size_mask[d->sz];
      uint32_t s = GET_SRC(d);
      PUT_DST(d, alu2(d->sub, a, s, d->sz));
      break;
    }
    case OP_ALUL7: {
      uint32_t s = GET_SRC(d);
      uint32_t k = (uint32_t)d->k;
      if (d->sub == A_AND1) k |= 0xFFFFFF80u;
      PUT_DST(d, alu2(d->sub, s, k & size_mask[d->sz], d->sz));
      break;
    }
    case OP_ALUL16: {
      if (d->x) {  /* SR target (MPLAB's simulator uses Wn instead of SR as the source operand) */
        uint32_t v = alu2(d->sub, (mdb_compat ? W[d->dr] : sr) & size_mask[d->sz], (uint32_t)d->k, d->sz);
        write_sr(v, d->sz);
      } else {
        int r = d->dr;
        if (mdb_compat && d->sub == A_SUBB)  /* MPLAB's simulator: Wn - lit16 - C */
          setreg(r, d->sz, add_f(W[r], ~(uint32_t)d->k, (sr & SR_C) ^ 1, d->sz, 1));
        else setreg(r, d->sz, alu2(d->sub, W[r] & size_mask[d->sz], (uint32_t)d->k & size_mask[d->sz], d->sz));
      }
      break;
    }
    case OP_ALUF: {
      uint32_t f = rdsz(d->addr, d->sz);
      uint32_t v = alu2(d->sub, f, W[d->sr] & size_mask[d->sz], d->sz);
      if (d->x) wrsz(d->addr, d->sz, v); else setreg(d->sr, d->sz, v);
      break;
    }
    case OP_UNW: {
      uint32_t s = GET_SRC(d);
      if (UNLIKELY(mdb_compat && d->sz == SZ_BZ && d->sub >= U_SL && d->sub <= U_RRNC)) {
        /* MPLAB's simulator: .bz rotates only move the byte (N, Z set), SL.bz clears C */
        uint32_t r = d->sub == U_SL ? (s << 1) & 0xFF : s;
        if (d->sub == U_SL) sr &= ~SR_C;
        set_nz(r, SZ_B, 0);
        PUT_DST(d, r);
        break;
      }
      PUT_DST(d, alu1(d->sub, s, d->sz));
      break;
    }
    case OP_UNF: {
      uint32_t sv = sr;
      uint32_t v = alu1(d->sub, rdsz(d->addr, d->sz), d->sz);
      if (mdb_compat && d->sub == U_NEG) sr = sv;  /* MPLAB's simulator: NEG f leaves the flags unchanged */
      if (d->x) wrsz(d->addr, d->sz, v); else setreg(d->dr, d->sz, v);
      break;
    }
    case OP_TSTF: {
      uint32_t v = rdsz(d->addr, d->sz);
      set_nz(v, d->sz, 0);
      if (!d->x) setreg(d->dr, d->sz, v);
      break;
    }
    case OP_SETF: wrsz(d->addr, d->sz, d->sub ? 0xFFFFFFFFu : 0); break;
    case OP_CP0F: {
      uint32_t v = rdsz(d->addr, d->sz);
      add_f(v, ~0u, 1, d->sz, 0);
      break;
    }
    case OP_SHL: {
      uint32_t s = GET_SRC(d);
      /* MPLAB's simulator: ASR by Wb uses all 32 bits of Wb */
      uint32_t n = d->x ? (uint32_t)d->k : shcnt_wb(d->sub, W[d->wbr]);
      PUT_DST(d, shift_n(d->sub, s, n, d->sz));
      break;
    }
    case OP_SHM: {
      uint32_t s = GET_SRC(d);
      uint32_t n = d->x ? (uint32_t)d->k : (W[d->wbr] & 0xFFFF);
      if (n > 32) n = 32;  /* multi-precision shifts saturate the count at 32 (as mdb; XC-DSC relies on it) */
      int r = d->dr;
      uint32_t f = sr & ~(SR_N | SR_Z);
      if (d->sub == U_SL) {
        uint64_t o = n >= 64 ? 0 : (uint64_t)s << n;
        int r1 = (r + 1) & 15;
        uint32_t lo = (uint32_t)o, hi = (uint32_t)(o >> 32) | W[r1];
        W[r] = lo; W[r1] = hi;
        if (!(uint32_t)(o >> 32) && (sr & SR_Z)) f |= SR_Z;  /* sticky Z on the bits shifted out */
        sr = (sr & ~SR_Z) | (f & SR_Z);
      } else {
        uint64_t in = (uint64_t)s << 32, o;
        if (d->sub == U_ASR) o = (uint64_t)((int64_t)in >> (n >= 63 ? 63 : n));
        else o = n >= 64 ? 0 : in >> n;
        int r0 = (r + 15) & 15;
        uint32_t hi = (uint32_t)(o >> 32), lo = (uint32_t)o | W[r0];
        W[r] = hi; W[r0] = lo;
        if (hi >> 31) f |= SR_N;
        if (!hi && (sr & SR_Z)) f |= SR_Z;
        sr = f;
      }
      break;
    }
    case OP_CP: {
      uint32_t a, b;
      if (d->x == 3) { a = W[d->wbr] & size_mask[d->sz]; b = (uint32_t)d->k; }
      else if (d->x == 2) { a = GET_SRC(d); b = (uint32_t)d->k; }
      else { a = W[d->wbr] & size_mask[d->sz]; b = GET_SRC(d); }
      if (d->sub == A_SUB) add_f(a, ~b, 1, d->sz, 0);
      else add_f(a, ~b, sr & SR_C, d->sz, 1);
      break;
    }
    case OP_CPF: {
      uint32_t f = rdsz(d->addr, d->sz), b = W[d->sr] & size_mask[d->sz];
      if (d->sub == A_SUB) add_f(f, ~b, 1, d->sz, 0);
      else add_f(f, ~b, sr & SR_C, d->sz, 1);
      break;
    }
    case OP_BITW: {
      int nb = size_bits[d->sz];
      uint32_t bit = (uint32_t)d->k & (uint32_t)(nb - 1);
      if (d->sm == M_DIR) {
        uint32_t v = W[d->sr], m = 1u << bit;
        int old = (v >> bit) & 1;
        switch (d->sub) {
          case B_CLR: v &= ~m; break;
          case B_SET: v |= m; break;
          case B_TG: v ^= m; break;
          case B_TSTS: v |= m; break;
          default: break;
        }
        if (d->sub == B_TST || d->sub == B_TSTS) {
          if (d->x) sr = (sr & ~SR_C) | (uint32_t)old; else sr = old ? sr & ~SR_Z : sr | SR_Z;
        }
        if (d->sub != B_TST) setreg(d->sr, d->sz, v);
      } else {
        uint32_t a = ea_calc(d->sm, d->sr, d->swb, size_bytes[d->sz]);
        uint32_t v = rdsz(a, d->sz), m = 1u << bit;
        int old = (v >> bit) & 1;
        switch (d->sub) {
          case B_CLR: v &= ~m; break;
          case B_SET: case B_TSTS: v |= m; break;
          case B_TG: v ^= m; break;
          default: break;
        }
        if (d->sub == B_TST || d->sub == B_TSTS) {
          if (d->x) sr = (sr & ~SR_C) | (uint32_t)old; else sr = old ? sr & ~SR_Z : sr | SR_Z;
        }
        if (d->sub != B_TST) wrsz(a, d->sz, v);
      }
      break;
    }
    case OP_BITF: {
      if (UNLIKELY(mdb_compat && (d->addr & 1))) {
        /* MPLAB's simulator, odd byte address: the modified byte is written back as a zero-extended
           32-bit value at that (unaligned) address, i.e. the 3 following bytes are cleared */
        uint32_t v = rd8(d->addr), m = 1u << (d->k & 7);
        int old = (v & m) != 0;
        if (d->sub == B_CLR) v &= ~m; else if (d->sub == B_TG) v ^= m; else if (d->sub != B_TST) v |= m;
        if (d->sub == B_TST || d->sub == B_TSTS) sr = old ? sr & ~SR_Z : sr | SR_Z;
        if (d->sub != B_TST) for (uint32_t i = 0; i < 4; i++) wr8(d->addr + i, i ? 0 : v);
        break;
      }
      uint32_t v = rd8(d->addr), m = 1u << (d->k & 7);
      int old = (v & m) != 0;
      switch (d->sub) {
        case B_CLR: v &= ~m; break;
        case B_SET: case B_TSTS: v |= m; break;
        case B_TG: v ^= m; break;
        default: break;
      }
      if (d->sub == B_TST || d->sub == B_TSTS) sr = old ? sr & ~SR_Z : sr | SR_Z;
      if (d->sub != B_TST) wr8(d->addr, v);
      break;
    }
    case OP_BSW: case OP_BTSTWB: {
      int nb = size_bits[d->sz];
      uint32_t bit = W[d->wbr] & (uint32_t)(nb - 1);
      uint32_t a = 0, v;
      if (d->sm == M_DIR) v = W[d->sr];
      else { a = ea_calc(d->sm, d->sr, d->swb, size_bytes[d->sz]); v = rdsz(a, d->sz); }
      if (op == OP_BTSTWB) {
        int old = (v >> bit) & 1;
        if (d->x) sr = (sr & ~SR_C) | (uint32_t)old; else sr = old ? sr & ~SR_Z : sr | SR_Z;
      } else {
        int b = d->x ? (int)(sr & SR_C) : (int)(((sr >> 1) & 1) ^ 1);  /* BSW.Z writes !Z */
        v = (v & ~(1u << bit)) | ((uint32_t)b << bit);
        if (d->sm == M_DIR) setreg(d->sr, d->sz, v); else wrsz(a, d->sz, v);
      }
      break;
    }
    case OP_BFEXT: case OP_BFINS: case OP_BFINSL: case OP_BFEXTF: case OP_BFINSF: {
      int lsb = d->k, msb = d->k2, nb = d->sz == SZ_L ? 32 : 16;
      int wid = msb >= lsb ? msb - lsb + 1 : 0;
      if (mdb_compat && wid == 32) wid = 0;  /* MPLAB's simulator: a 32-bit wide field does nothing */
      uint32_t fm = wid >= 32 ? 0xFFFFFFFFu : ((1u << wid) - 1);
      if (op == OP_BFEXT || op == OP_BFEXTF) {
        uint32_t v = op == OP_BFEXT ? GET_SRC(d) : rdsz(d->addr, d->sz);
        W[d->wbr] = lsb >= 32 ? 0 : (v >> lsb) & fm & size_mask[d->sz];
      } else {
        uint32_t ins = op == OP_BFINSL ? d->addr : W[d->wbr];
        uint32_t m = (lsb >= 32 ? 0 : fm << lsb) & (nb == 32 ? 0xFFFFFFFFu : 0xFFFFu);
        if (op == OP_BFINSF) {
          uint32_t v = rdsz(d->addr, d->sz);
          wrsz(d->addr, d->sz, (v & ~m) | ((ins << lsb) & m));
        } else if (d->sm == M_DIR || d->sm == M_SR) {
          uint32_t v = get_op(d->sm, d->sr, 0, d->sz);
          put_op(d->sm, d->sr, 0, d->sz, (v & ~m) | ((ins << lsb) & m));
        } else {
          uint32_t a = ea_calc(d->sm, d->sr, d->swb, size_bytes[d->sz]);
          uint32_t v = rdsz(a, d->sz);
          wrsz(a, d->sz, (v & ~m) | ((ins << lsb) & m));
        }
      }
      break;
    }
    case OP_MOV: {
      uint32_t s = GET_SRC(d);
      PUT_DST(d, s);
      break;
    }
    case OP_MOVR: {
      uint32_t s = GET_SRC(d);
      PUT_DST(d, s);
      warn_misc("MOV with bit-reversed addressing executed as plain MOV");
      break;
    }
    case OP_MOVFW: setreg(d->dr, d->sz, rdsz(d->addr, d->sz)); break;
    case OP_MOVWF: case OP_MOVXF: wrsz(d->addr, d->sz, op == OP_MOVXF ? GET_SRC(d) : W[d->sr]); break;
    case OP_MOVLOS: setreg(d->dr, d->sz, rdsz(W[d->sr] + (uint32_t)d->k, d->sz)); break;
    case OP_MOVLOD: wrsz(W[d->dr] + (uint32_t)d->k, d->sz, W[d->sr]); break;
    case OP_MOVL: PUT_DST(d, (uint32_t)d->k); break;
    case OP_MOVS:
      if (d->dm == M_DIR && d->sz != SZ_B)  /* sign-extended to 32 bits (mdb: MOVS.w zero-extends) */
        W[d->dr] = (mdb_compat && d->sz == SZ_W) ? ((uint32_t)d->k & 0xFFFF) : (uint32_t)d->k;
      else PUT_DST(d, (uint32_t)d->k);
      break;
    case OP_EXCH: { uint32_t t = W[d->sr]; W[d->sr] = W[d->dr]; W[d->dr] = t; break; }
    case OP_MOVIF: {
      uint32_t v = movif_cond(d->sub) ? W[d->wbr] : W[d->sr];
      PUT_DST(d, v & size_mask[d->sz]);
      break;
    }
    case OP_SWAP: {
      uint32_t v = W[d->dr];
      switch (d->sz) {
        case SZ_B: v = (v & ~0xFFu) | ((v >> 4) & 0x0F) | ((v << 4) & 0xF0); break;
        case SZ_BZ: v = ((v >> 4) & 0x0F) | ((v << 4) & 0xF0); break;
        case SZ_W: v = (v & 0xFFFF0000u) | ((v >> 8) & 0xFF) | ((v << 8) & 0xFF00); break;
        default: v = __builtin_bswap32(v); break;
      }
      W[d->dr] = v;
      break;
    }
    case OP_SE: case OP_ZE: {
      uint32_t s = GET_SRC(d), v;
      if (op == OP_SE) v = d->sz == SZ_B ? (uint32_t)(int32_t)(int8_t)s : (uint32_t)(int32_t)(int16_t)s;
      else v = s;
      W[d->dr] = v;
      uint32_t f = sr & ~(SR_C | SR_N | SR_Z);
      if (!v) f |= SR_Z;
      if (op == OP_SE) { if (v >> 31) f |= SR_N; else f |= SR_C; }
      else f |= SR_C;
      if (!(op == OP_ZE && mdb_compat)) sr = f;  /* MPLAB's simulator: ZE leaves the flags unchanged */
      break;
    }
    case OP_MUL: case OP_MULL: {
      /* MUL: sub = 0 SS, 1 US, 2 SU, 3 UU (signedness of Wb, Ws); MULL: bit0 Ws unsigned, bit1 lit
         unsigned */
      int word = d->sz == SZ_W;
      uint32_t s = GET_SRC(d);
      int64_t a, b;
      if (op == OP_MUL) {
        uint32_t wb = W[d->wbr];
        int ua = d->sub == 1 || d->sub == 3, ub = d->sub == 2 || d->sub == 3;
        a = word ? (ua ? (int64_t)(uint16_t)wb : (int64_t)(int16_t)wb) : (ua ? (int64_t)wb : (int64_t)(int32_t)wb);
        b = word ? (ub ? (int64_t)(uint16_t)s : (int64_t)(int16_t)s) : (ub ? (int64_t)s : (int64_t)(int32_t)s);
      } else {
        int us = d->sub & 1;
        a = word ? (us ? (int64_t)(uint16_t)s : (int64_t)(int16_t)s) : (us ? (int64_t)s : (int64_t)(int32_t)s);
        b = (int64_t)d->k;
      }
      uint64_t p = (uint64_t)((__int128)a * b);
      W[d->dr] = (uint32_t)p;
      if (d->x) W[(d->dr + 1) & 15] = (uint32_t)(p >> 32);
      break;
    }
    case OP_MULF: {
      uint32_t f = rdsz(d->addr, d->sz), w = W[d->sr] & size_mask[d->sz];
      W[2] = (uint32_t)((uint64_t)f * w);
      break;
    }
    case OP_MULACC: {
      /* MULIxx/MULFxx: product -> ACC[63:0] (fractional: << 1), sign-extended to 72 bits */
      int word = d->sz == SZ_W;
      uint32_t s = GET_SRC(d);
      uint32_t b = d->k2 ? (uint32_t)d->k : W[d->wbr];
      int ub, us;  /* sub: 0 SS, 1 US, 2 SU, 3 UU (Wb/lit, Ws) */
      if (d->k2) { us = d->sub == 1 || d->sub == 3; ub = d->sub >= 2; }
      else { ub = d->sub == 1 || d->sub == 3; us = d->sub == 2 || d->sub == 3; }
      int64_t x = d->k2 ? (int64_t)d->k : dsp_ext(b, word, ub);
      int64_t y = dsp_ext(s, word, us);
      __int128 p = (__int128)x * y;
      if (!d->x2) p <<= 1;
      int64_t p64 = (int64_t)(uint64_t)p;
      __int128 v = (ub && us) ? (__int128)(uint64_t)p64 : (__int128)p64;
      acc[d->x] = sext72(v);
      break;
    }
    case OP_DIV: case OP_DIVL:
      if (rep_first) do_div(d);
      break;

    case OP_BRACC: {
      int t = cond_true(d->sub);
      cyc += (unsigned)cbr_cost(t, d->k);
      if (t) set_target(d->addr, &npc);
      break;
    }
    case OP_BRA: set_target(d->addr, &npc); break;
    case OP_DTB: {
      W[d->sr] -= 1;
      int t = W[d->sr] != 0;
      cyc += (unsigned)cbr_cost(t, d->k);
      if (t) set_target(d->addr, &npc);
      break;
    }
    case OP_BRAW:
      if (!mdb_compat) cyc += 3;
      set_target((pc + 4 + 2u * (uint32_t)sext32(W[d->sr] & 0xFFFFF, 20)) & 0xFFFFFF, &npc);
      break;
    case OP_RCALL: push32(npc); set_target(d->addr, &npc); break;
    case OP_RCALLW: {
      if (!mdb_compat) cyc += 3;
      uint32_t t = (pc + 4 + 2u * (uint32_t)sext32(W[d->sr] & 0xFFFFF, 20)) & 0xFFFFFF;
      push32(npc); set_target(t, &npc);
      break;
    }
    case OP_CALL: push32(npc); set_target(d->addr, &npc); break;
    case OP_CALLW: {
      if (!mdb_compat) cyc += 3;
      uint32_t t = W[d->sr] & 0xFFFFFF;
      push32(npc); set_target(t, &npc);
      break;
    }
    case OP_GOTO: set_target(d->addr, &npc); break;
    case OP_GOTOW: if (!mdb_compat) cyc += 3; set_target(W[d->sr] & 0xFFFFFF, &npc); break;
    case OP_RETURN: case OP_RETLW: {
      if (!mdb_compat) cyc += 3;
      uint32_t t = pop32() & 0xFFFFFE;
      if (op == OP_RETLW) {
        uint32_t k = (uint32_t)d->k;
        if (d->sz == SZ_B) W[d->dr] = (W[d->dr] & ~0xFFu) | (k & 0xFF);
        else W[d->dr] = d->sz == SZ_BZ ? (k & 0xFF) : (k & 0xFFFF);
      }
      set_target(t, &npc);
      break;
    }
    case OP_RETFIE: {
      if (!mdb_compat) cyc += 3;
      uint32_t t = pop32() & 0xFFFFFE;
      uint32_t s = pop32();
      sr = (sr & ~0xFFFFu) | (s & 0xFFFFu);
      set_target(t, &npc);
      break;
    }
    case OP_REPEAT: case OP_REPEATW: {
      uint32_t n = op == OP_REPEAT ? (uint32_t)d->k : W[d->sr];
      rcount = n;
      if (n) { sr |= SR_RA; rep_pending = 1; rep_left = n + 1; }
      break;
    }
    case OP_LNK: push32(W[14]); W[14] = W[15]; W[15] += (uint32_t)d->k; break;
    case OP_ULNK: W[15] = W[14]; W[14] = pop32(); break;
    case OP_PUSHF: push32(rd32(d->addr)); break;
    case OP_POPF: wr32(d->addr, pop32()); break;
    case OP_DISICTL: {
      uint32_t old = rd32(0x0C) & 7;
      uint32_t nv = d->sub ? (W[d->sr] & 7) : ((uint32_t)d->k & 7);
      uint32_t v; memcpy(&v, mem + 0x0C, 4); v = (v & ~7u) | nv; memcpy(mem + 0x0C, &v, 4);
      if (d->x) put_op(d->dm, d->dr, 0, SZ_L, old);
      break;
    }
    case OP_CTXTSWP: {
      uint32_t c = d->x ? (W[d->sr] & 7) : ((uint32_t)d->k & 7);
      if (c != 0) { stop_err("CTXTSWP to an alternate W register context (not simulated)"); return 0; }
      break;
    }
    case OP_FF: {
      uint32_t v = GET_SRC(d);
      int nb = d->sz == SZ_L ? 32 : 16;
      v &= d->sz == SZ_L ? 0xFFFFFFFFu : 0xFFFFu;
      int32_t res; int c = 0;
      if (d->sub == 0) {  /* FF1L */
        if (!v) { res = 0; c = 1; } else res = __builtin_clz(v) - (32 - nb) + 1;
      } else if (d->sub == 1) {  /* FF1R */
        if (!v) { res = 0; c = 1; } else res = __builtin_ctz(v) + 1;
      } else {  /* FBCL */
        int sign = (v >> (nb - 1)) & 1, i;
        res = -(nb - 1); c = 1;
        for (i = nb - 2; i >= 0; i--)
          if ((int)((v >> i) & 1) != sign) { res = -(nb - 2 - i); c = 0; break; }
      }
      if (mdb_compat && d->sub == 2) {  /* MPLAB's simulator: FBCL.w zero-extends; FBCL.l of a negative value = -31 */
        if (nb == 16) res &= 0xFFFF;
        else if (v >> 31) { res = -31; c = 1; }
      }
      W[d->dr] = (uint32_t)res;
      sr = (sr & ~SR_C) | (uint32_t)c;
      break;
    }
    case OP_FLIM: {
      /* sub: 0 FLIM, 1 FLIM(.v) with Wnd, 2 MIN, 3 MAX */
      int word = d->sz == SZ_W;
      uint32_t a = 0;
      int32_t v;
      int dir = d->sm == M_DIR;
      if (dir) v = word ? (int16_t)W[d->sr] : (int32_t)W[d->sr];
      else { a = ea_calc(d->sm, d->sr, d->swb, size_bytes[d->sz]); v = word ? (int16_t)rd16(a) : (int32_t)rd32(a); }
      int32_t hi = word ? (int16_t)W[d->wbr] : (int32_t)W[d->wbr];
      int32_t lo = word ? (int16_t)W[(d->wbr + 1) & 15] : (int32_t)W[(d->wbr + 1) & 15];
      int32_t nv = v, ex = 0;
      uint32_t f = sr & ~(SR_N | SR_Z | SR_OV);
      /* PRM semantics (signed compares); MPLAB's simulator compares unsigned */
      int gt = mdb_compat ? (uint32_t)v > (uint32_t)hi : v > hi;
      int lt = mdb_compat ? (uint32_t)v < (uint32_t)lo : v < lo;
      int lth = mdb_compat ? (uint32_t)v < (uint32_t)hi : v < hi;
      if (d->sub <= 1) {
        if (gt) { nv = hi; ex = d->x ? v - hi : 1; }
        else if (lt) { nv = lo; f |= SR_N; ex = d->x ? v - lo : -1; }
        else f |= SR_Z;
      } else if (d->sub == 2) {  /* MIN Wb, Ws: lower limit Wb */
        if (lth) { nv = hi; f |= SR_N; } else f |= SR_Z;
      } else {                   /* MAX Wb, Ws: upper limit Wb */
        if (gt) nv = hi; else f |= SR_Z;
      }
      sr = f;
      if (nv != v) {
        if (dir) setreg(d->sr, d->sz, (uint32_t)nv);
        else wrsz(a, d->sz, (uint32_t)nv);
      }
      if (d->sub == 1) put_op(d->dm2, d->dr2, 0, d->sz, (uint32_t)ex);
      break;
    }
    case OP_FPUCTL: {
      uint32_t *r = (d->x & 2) ? &fcr : &fsr;
      if (d->sub) *r |= (uint32_t)d->k; else *r &= (uint32_t)d->k | 0xFFFF0000u;
      break;
    }
    case OP_FPUMOV:  /* 16-bit mov.l Ws, Fd (x=0) / mov.l Fs, Wd (x=1) */
      if (d->x) W[d->sr] = freg[d->k & 31]; else freg[d->k & 31] = W[d->sr];
      break;
    case OP_FPUPUSH: {  /* 16-bit push.l Fs (x=0) / pop.l Fd (x=1): reg = bits 8..4, R = bit 1 */
      int r = (d->k >> 4) & 31, R = (d->k >> 1) & 1;
      uint32_t *p = R ? (r == 1 ? &fcr : &fsr) : &freg[r];
      if (d->x) *p = pop32(); else push32(*p);
      break;
    }
    case OP_FMOV: {
      uint32_t *fs = d->x2 && d->sub <= 1 ? (d->x == 1 ? &fcr : &fsr) : &freg[d->x & 31];
      switch (d->sub) {
        case 0: PUT_DST(d, *fs); break;
        case 1: *fs = GET_SRC(d); break;
        case 2: wr32(W[d->dr] + (uint32_t)d->k, freg[d->x & 31]); break;
        case 3: freg[d->x & 31] = rd32(W[d->sr] + (uint32_t)d->k); break;
        case 4: freg[d->x & 31] = (uint32_t)d->k; break;
        default: freg[d->x & 31] = freg[d->x2 & 31]; break;
      }
      break;
    }

    /* ---- DSP ---- */
    case OP_ACCLD: {
      /* sub: 0 LAC, 1 LLAC, 2 LUAC, 3 ADD Ws, 4 SUB Ws, 5 SFTAC Ws */
      int a = d->x, word = d->sz == SZ_W;
      uint32_t s = GET_SRC(d);
      __int128 v;
      acc_noflags = d->sub <= 2 || d->sub == 5;
      switch (d->sub) {
        case 0: v = (__int128)dsp_ext(s, word, 0) << (word ? 48 : 32); acc_set(a, acc_shift(v, d->k)); break;
        case 1: v = (acc[a] & ~(__int128)0xFFFFFFFFu) | s; acc_set(a, acc_shift(sext72(v), d->k)); break;
        case 2: v = (acc[a] & ((((__int128)1) << 64) - 1)) | ((__int128)(int8_t)s << 64); acc_set(a, acc_shift(v, d->k)); break;
        case 3: case 4:
          v = acc_shift((__int128)dsp_ext(s, word, 0) << (word ? 48 : 32), d->k);
          acc_set(a, d->sub == 3 ? acc[a] + v : acc[a] - v);
          break;
        default: acc_set(a, acc_shift(acc[a], sext32(s, 16) > 72 ? 72 : sext32(s & 0xFFFF, 16))); break;
      }
      acc_noflags = 0;
      break;
    }
    case OP_ACCST: {
      /* sub: 0 SAC, 1 SACR lit, 2 SLAC, 3 SUAC, 4 SACR Ws */
      int a = d->x, word = d->sz == SZ_W;
      int k = d->sub == 4 ? sext32(W[d->sr] & 0xFFFF, 16) : d->k;
      __int128 v = acc_shift(acc[a], k);
      uint32_t out;
      switch (d->sub) {
        case 0: out = sat_word((int64_t)(v >> (word ? 48 : 32)), word); break;
        case 1: case 4: {  /* SACR: round ACC[63:32] (or [63:48]) first, then shift (PRM: Post-shift(Round)) */
          int sh = word ? 48 : 32;
          __int128 r = acc_shift((__int128)acc_round(acc[a], word) << sh, k);
          out = sat_word((int64_t)(r >> sh), word);
          break;
        }
        case 2: out = (uint32_t)v; break;
        default: out = (uint32_t)(int32_t)(int8_t)(v >> 64); break;
      }
      (void)acc_store_val;
      PUT_DST(d, out);
      break;
    }
    case OP_SFTACL: acc_noflags = 1; acc_set(d->x, acc_shift(acc[d->x], d->k)); acc_noflags = 0; break;
    case OP_ACCX: {
      /* sub: 0 NORM, 1 MIN acc (+Wd), 2 MAX acc (+Wd) */
      int a = d->x, b = !a;
      if (d->sub == 0) {
        /* normalise: shift left until bits 71..62 hold a sign change at 63/62; Wd = shift count */
        __int128 v = acc[a];
        int n = 0;
        if (v != 0) {
          while (n < 71 && ((v >> 62) == 0 || (v >> 62) == -1)) { v *= 2; n++; }
          while (n > -8 && (v > ACC_MAX64 || v < ACC_MIN64)) { v >>= 1; n--; }
        }
        acc[a] = v;
        PUT_DST(d, (uint32_t)(-n));
        uint32_t f = sr & ~(SR_N | SR_Z);
        if (v < 0) f |= SR_N;
        if (v == 0) f |= SR_Z;
        sr = f;
      } else {
        __int128 diff = acc[a] - acc[b];
        uint32_t f = sr & ~(SR_N | SR_Z | SR_OV);
        int32_t ex = 0;
        int hit = d->sub == 1 ? diff < 0 : diff > 0;
        if (hit) { acc[a] = acc[b]; if (d->sub == 1) f |= SR_N; ex = d->k2 ? (int32_t)diff : (d->sub == 1 ? -1 : 1); }
        else f |= SR_Z;
        sr = f;
        if (d->dm != 7 || 1) PUT_DST(d, (uint32_t)ex);
      }
      break;
    }
    case OP_ACCOP: {
      /* 16-bit: 0 ADD A/B, 1 SUB, 2 NEG, 3 MIN, 4 CLR, 5 MAX */
      int a = d->x, b = !a;
      switch (d->sub) {
        case 0: acc_set(a, acc[0] + acc[1]); break;
        case 1: acc_set(a, acc[a] - acc[b]); break;
        case 2:  /* mdb: NEG acc = one's complement of ACC[71:32], two's complement of ACC[31:0] */
          if (mdb_compat) acc_set(a, ((~(acc[a] >> 32)) * ((__int128)1 << 32)) | ((-acc[a]) & 0xFFFFFFFFu));
          else acc_set(a, -acc[a]);
          break;
        case 4: acc[a] = 0; sr &= a ? ~(SR_OB | SR_SB) : ~(SR_OA | SR_SA); acc_set(a, 0); break;
        default: {
          __int128 diff = acc[a] - acc[b];
          uint32_t f = sr & ~(SR_N | SR_Z | SR_OV);
          int hit = d->sub == 3 ? diff < 0 : diff > 0;
          if (hit) { acc[a] = acc[b]; if (d->sub == 3) f |= SR_N; } else f |= SR_Z;
          sr = f;
        }
      }
      break;
    }
    case OP_DSPMAC: {
      /* sub: 0 MAC, 1 MSC, 2 MPY, 3 MPYN, 4 SQRAC, 5 SQRSC, 6 SQR, 7 SQRN, 8 ED, 9 EDAC */
      int a = d->x, word = d->sz == SZ_W, uns = (corcon & CC_US) != 0;
      int I = (d->k >> 2) & 7, ii = d->k & 3;
      uint32_t xv = dsp_fetch(I, d->sr, ii, word), yv;
      int64_t x = dsp_ext(xv, word, uns), y;
      if (d->sub >= 4 && d->sub <= 7) y = x;
      else {
        int J = (d->k2 >> 2) & 7, jj = d->k2 & 3;
        yv = dsp_fetch(J, d->wbr, jj, word);
        y = dsp_ext(yv, word, uns);
      }
      __int128 p, v = acc[a];
      if (d->sub >= 8) { int64_t df = x - y; p = dsp_prod(df, df, word); }
      else p = dsp_prod(x, y, word);
      switch (d->sub) {
        case 0: case 4: v += p; break;
        case 1: case 5: v -= p; break;
        case 2: case 6: case 8: v = (word && !(corcon & CC_IF)) ? (p + (acc[a] & 0xFFFFFFFF)) : p; break;
        case 3: case 7: v = -p; break;
        default: v += p; break;
      }
      acc_set(a, v);
      dsp_awb(!a, d->x2, word);
      break;
    }
    default: stop_err("unimplemented instruction"); return 0;
  }
  pc = npc;
  if (UNLIKELY(d->chk15)) {
    if (W[15] < ram_begin) { stop_err("stack underflow (W15 below RAM)"); return 0; }
    if (splim_set && W[15] > splim) { stop_err("stack error trap (W15 > SPLIM)"); return 0; }
    if (W[15] & 3) { stop_err("stack error trap (W15 misaligned)"); return 0; }
  }
  return 0;
}

/* Slow-path wrapper handling REPEAT around step(). */
static __attribute__((always_inline)) inline int step_loops(const int tracing) {
  if (LIKELY(!rep_pending)) return step(tracing);
  rep_pending = 0;
  /* the repeated instruction is the next executable one (NEOP alignment padding is skipped) */
  while (in_code(pc) && ins_at(pc)->op == OP_NEOP) { pc += 2; icount++; }
  uint32_t tpc = pc;
  int iter = 0;
  while (rep_left) {
    rep_first = iter++ == 0;
    if (rep_left == 1) sr &= ~SR_RA;
    pc = tpc;
    if (step(tracing)) return 1;
    if (err) return 0;
    if (rep_pending) { stop_err("REPEAT of a REPEAT/flow-change instruction"); return 0; }
    rep_left--;
    rcount = rep_left ? rep_left - 1 : 0;
    if (cyc >= cyc_limit) return 0;
  }
  rep_first = 1;
  return 0;
}

static void run_loop(const int tracing) {
  for (;;) {
    if (UNLIKELY(cyc >= cyc_limit)) return;
    if (step_loops(tracing)) return;
    if (UNLIKELY(err)) return;
  }
}
static void run(void) { if (trace_n) run_loop(1); else run_loop(0); }

/* ------------------------------------------------------------------------------------------ */
/* loading                                                                                     */

typedef struct { char *name; uint32_t addr; int is_code; } sym_t;
static sym_t *syms; static int nsyms;
static sym_t *find_sym(const char *n) {
  for (int i = 0; i < nsyms; i++) if (!strcmp(syms[i].name, n)) return &syms[i];
  return NULL;
}
static void prog_byte(uint32_t a, uint8_t v) {
  if (a >= MEMSZ) return;
  mem[a] = v;
  attr[a] |= A_PROG;
}

static int load_hex(const char *fn) {
  FILE *f = fopen(fn, "r");
  if (!f) { perror(fn); return 0; }
  char line[1100]; uint32_t base = 0;
  while (fgets(line, sizeof line, f)) {
    if (line[0] != ':') continue;
    unsigned n, a, t;
    if (sscanf(line + 1, "%2x%4x%2x", &n, &a, &t) != 3) continue;
    uint8_t b[256];
    for (unsigned i = 0; i < n; i++) { unsigned x; sscanf(line + 9 + 2 * i, "%2x", &x); b[i] = (uint8_t)x; }
    if (t == 0) { for (unsigned i = 0; i < n; i++) prog_byte(base + a + i, b[i]); }
    else if (t == 1) break;
    else if (t == 2) base = (uint32_t)((b[0] << 8) | b[1]) << 4;
    else if (t == 4) base = (uint32_t)((b[0] << 8) | b[1]) << 16;
  }
  fclose(f);
  return 1;
}

/* Minimal ELF32 reader: non-writable allocated PROGBITS sections (program memory; data sections
   are initialised by the C startup code from .dinit) and the symbol table. */
static int load_elf(const char *fn, int want_prog) {
  FILE *f = fopen(fn, "rb");
  if (!f) { perror(fn); return 0; }
  fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
  uint8_t *buf = malloc((size_t)sz);
  if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { fclose(f); return 0; }
  fclose(f);
  if (sz < 52 || memcmp(buf, "\177ELF", 4)) { fprintf(stderr, "%s: not an ELF file\n", fn); return 0; }
#define U16(p) ((uint32_t)(p)[0] | ((uint32_t)(p)[1] << 8))
#define U32(p) ((uint32_t)(p)[0] | ((uint32_t)(p)[1] << 8) | ((uint32_t)(p)[2] << 16) | ((uint32_t)(p)[3] << 24))
  uint32_t shoff = U32(buf + 32);
  uint32_t shentsize = U16(buf + 46), shnum = U16(buf + 48);
  if (want_prog) {
    for (uint32_t i = 0; i < shnum; i++) {
      uint8_t *sh = buf + shoff + i * shentsize;
      uint32_t type = U32(sh + 4), flags = U32(sh + 8), addr = U32(sh + 12), off = U32(sh + 16), size = U32(sh + 20);
      if (type != 1 || !size || !(flags & 2) || (flags & 1)) continue;  /* PROGBITS, ALLOC, !WRITE */
      for (uint32_t k = 0; k < size; k++) prog_byte(addr + k, buf[off + k]);
    }
  }
  for (uint32_t i = 0; i < shnum; i++) {
    uint8_t *sh = buf + shoff + i * shentsize;
    if (U32(sh + 4) != 2) continue; /* SHT_SYMTAB */
    uint32_t off = U32(sh + 16), size = U32(sh + 20), link = U32(sh + 24), entsize = U32(sh + 36);
    uint8_t *strsh = buf + shoff + link * shentsize;
    uint32_t stroff = U32(strsh + 16);
    for (uint32_t k = 0; k + entsize <= size; k += entsize) {
      uint8_t *s = buf + off + k;
      uint32_t name = U32(s), value = U32(s + 4), shndx = U16(s + 14);
      if (!name || shndx == 0) continue;
      const char *nm = (const char *)buf + stroff + name;
      int is_code = 0;
      if (shndx < shnum) is_code = (U32(buf + shoff + shndx * shentsize + 8) & 4) != 0;
      syms = realloc(syms, (nsyms + 1) * sizeof *syms);
      syms[nsyms].name = strdup(nm); syms[nsyms].addr = value; syms[nsyms].is_code = is_code;
      nsyms++;
    }
  }
  free(buf);
  return 1;
}

/* ------------------------------------------------------------------------------------------ */
/* device setup                                                                                */

static int setup_device(const char *name) {
  dev = p33a_find_device(name);
  if (!dev) return 0;
  mem = calloc(MEMSZ, 1); attr = malloc(MEMSZ);
  if (!mem || !attr) { fprintf(stderr, "out of memory\n"); exit(1); }
  memset(attr, A_UNIMPL, MEMSZ);
  ram_begin = (uint32_t)dev->ram_begin; ram_end = (uint32_t)dev->ram_end;
  for (uint32_t a = ram_begin; a < ram_end; a++) attr[a] = A_UNINIT;
  /* implemented SFRs: plain storage initialised to the POR value */
  for (unsigned i = dev->sfr_first; i < dev->sfr_first + dev->sfr_count; i++) {
    const p33a_reg_t *r = &p33a_sfr[i];
    uint32_t a = (uint32_t)r->addr, v = (uint32_t)r->por;
    if (a + 4 > MEMSZ) continue;
    memcpy(mem + a, &v, 4);
    memset(attr + a, 0, 4);
  }
  /* program memory (flash, config, OTP, ...): readable, erased = 0xFF */
  for (unsigned i = dev->prog_first; i < dev->prog_first + dev->prog_count; i++) {
    const p33a_prog_region_t *r = &p33a_prog_region[i];
    for (uint32_t a = (uint32_t)r->begin; a < (uint32_t)r->end && a < MEMSZ; a++) { mem[a] = 0xFF; attr[a] = A_FLASH; }
  }
  cbase = (uint32_t)dev->flash_begin; cend = (uint32_t)dev->flash_end;
  /* core SFRs handled specially */
  static const int core[] = {P33A_R_PC, P33A_R_SPLIM, P33A_R_RCOUNT, P33A_R_CORCON, P33A_R_MODCON};
  for (unsigned i = 0; i < sizeof core / sizeof core[0]; i++) {
    unsigned long a = dev->sfr[core[i]];
    if (a != P33A_ABSENT) memset(attr + a, A_SPECIAL, 4);
  }
  if (dev->sfr[P33A_R_T1CON] != P33A_ABSENT) {
    a_t1con = (uint32_t)dev->sfr[P33A_R_T1CON]; a_tmr1 = (uint32_t)dev->sfr[P33A_R_TMR1]; a_pr1 = (uint32_t)dev->sfr[P33A_R_PR1];
    memset(attr + a_t1con, A_SPECIAL, 4); memset(attr + a_tmr1, A_SPECIAL, 4); memset(attr + a_pr1, A_SPECIAL, 4);
    memcpy(&t1con, mem + a_t1con, 4); memcpy(&pr1, mem + a_pr1, 4); memcpy(&t1_base_val, mem + a_tmr1, 4);
  }
  (void)a_ccp1tmr;
  corcon = 0x20;
  if (dev->sfr[P33A_R_CORCON] != P33A_ABSENT) { uint32_t v; memcpy(&v, mem + dev->sfr[P33A_R_CORCON], 4); corcon = v ? v : 0x20; }
  return 1;
}

static void usage(void) {
  fprintf(stderr, "usage: pic33asim [-d DEVICE] [--mark SYM|0xADDR]... [--done SYM] [--check-from SYM] [--stack]\n"
                  "                 [--print SYM[:N]]... [--dump SYM|ADDR:N]... [--mdb-compat] [--mark-regs]\n"
                  "                 [-l CYCLES] [-s] [-t N] prog.elf|prog.hex\n");
  exit(1);
}

static int stackrep;
int main(int argc, char **argv) {
  const char *dname = "dsPIC33AK128MC106", *fn = NULL, *donesym = "_done", *checksym = "_main";
  const char *marks[MAXMARK]; int nmarks = 0;
  const char *prints[32]; int nprints = 0;
  const char *dumps[32]; int ndumps = 0;
  int stats = 0;
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (!strcmp(a, "-d") && i + 1 < argc) dname = argv[++i];
    else if (!strcmp(a, "--mark") && i + 1 < argc) { if (nmarks < MAXMARK) marks[nmarks++] = argv[++i]; }
    else if (!strcmp(a, "--done") && i + 1 < argc) donesym = argv[++i];
    else if (!strcmp(a, "--check-from") && i + 1 < argc) checksym = argv[++i];
    else if (!strcmp(a, "--stack")) stackrep = 1;
    else if (!strcmp(a, "--print") && i + 1 < argc) { if (nprints < 32) prints[nprints++] = argv[++i]; }
    else if (!strcmp(a, "--dump") && i + 1 < argc) { if (ndumps < 32) dumps[ndumps++] = argv[++i]; }
    else if (!strcmp(a, "--mdb-compat")) mdb_compat = 1;
    else if (!strcmp(a, "--mark-regs")) markregs = 1;
    else if (!strcmp(a, "--no-dptr-stall")) stall_dptr = 0;
    else if (!strcmp(a, "-l") && i + 1 < argc) cyc_limit = (uint64_t)strtod(argv[++i], NULL);
    else if (!strcmp(a, "-t") && i + 1 < argc) trace_n = strtoull(argv[++i], NULL, 0);
    else if (!strcmp(a, "-s")) stats = 1;
    else if (a[0] == '-') usage();
    else fn = a;
  }
  if (!fn) usage();
  if (!setup_device(dname)) { fprintf(stderr, "unknown device %s\n", dname); return 1; }
  compile_pats();

  char base[1024], f2[1100];
  snprintf(base, sizeof base, "%s", fn);
  char *dot = strrchr(base, '.');
  int is_hex = dot && !strcmp(dot, ".hex");
  if (dot && (!strcmp(dot, ".hex") || !strcmp(dot, ".elf"))) *dot = 0;
  if (is_hex) {
    if (!load_hex(fn)) return 1;
    snprintf(f2, sizeof f2, "%s.elf", base);
    FILE *t = fopen(f2, "rb");
    if (t) { fclose(t); load_elf(f2, 0); }
  } else if (!load_elf(fn, 1)) return 1;

  ncode = (cend - cbase) / 2;
  code = calloc(ncode + 8, sizeof *code);
  brk_orig = calloc(ncode + 8, 1);
  for (uint32_t i = 0; i < ncode; i++) {
    decode_at(cbase + 2 * i);
    ins_t *d = &code[i];
    d->rmask |= stall_dptr ? d->dptr : 0;
    if (mdb_compat) {
      /* MPLAB's simulator: no RAW stalls; EXCH, ASRM/LSRM/SLM, FLIM.V, MIN.V/MAX.V and BRA Wn take
         1 cycle (PRM: 2) */
      d->rmask = 0;
      if (d->op == OP_EXCH || d->op == OP_SHM || d->op == OP_FLIM || d->op == OP_ACCX || d->op == OP_BRAW ||
          (d->op == OP_FMOV && d->sub == 4)) d->cyc = 1;
    }
  }
  for (uint32_t i = ncode; i < ncode + 8; i++) { code[i].op = OP_UNPROG; code[i].len = 2; }
  /* specialised forms of the most frequent instructions */
  for (uint32_t i = 0; i < ncode; i++) {
    ins_t *d = &code[i];
    if (d->op == OP_ALUL7 && !mdb_compat) d->x2 = 0;
    if (d->sz != SZ_L) continue;
    int rr = d->sm == M_DIR && d->dm == M_DIR;
    switch (d->op) {
      case OP_ALU: if (rr) { d->op = OP_ALU_RRL; d->sz = SZ_L; } break;
      case OP_ALUL7: if (rr) { d->op = OP_ALUL7_RRL; if (d->sub == A_AND1) d->k |= (int32_t)0xFFFFFF80u; } break;
      case OP_SHL: if (rr) d->op = OP_SHL_RRL; break;
      case OP_CP: if (d->x == 3 || d->sm == M_DIR) d->op = OP_CP_RL; break;
      case OP_MOV:
        if (rr) d->op = OP_MOV_RR;
        else if (d->sm == M_DIR && d->dm == M_POSTINC) d->op = OP_MOV_PUSH;
        else if (d->sm == M_PREDEC && d->dm == M_DIR) d->op = OP_MOV_POP;
        break;
      case OP_MOVL: if (d->dm == M_DIR) d->op = OP_MOVL_R; break;
      default: break;
    }
  }
  /* fold NEOP alignment padding (0 cycles) into the preceding 16-bit instruction */
  for (uint32_t i = 0; i + 1 < ncode; i += 2)
    if (code[i].len == 2 && code[i + 1].op == OP_NEOP && code[i].op != OP_NEOP && code[i].op != OP_UNPROG &&
        code[i].op != OP_ILL)
      code[i].len = 4;

  sym_t *ds = find_sym(donesym);
  if (ds) done_addr = ds->addr; else fprintf(stderr, "warning: stop symbol %s not found\n", donesym);
  for (int i = 0; i < nmarks; i++) {
    sym_t *m = find_sym(marks[i]);
    if (!m && !strncmp(marks[i], "0x", 2)) { mark_addr[nmark] = (uint32_t)strtoul(marks[i], NULL, 16); mark_name[nmark] = marks[i]; nmark++; continue; }
    if (!m) { fprintf(stderr, "mark symbol %s not found\n", marks[i]); return 1; }
    mark_addr[nmark] = m->addr; mark_name[nmark] = marks[i]; nmark++;
  }
  uint32_t bks[MAXMARK + 2]; int nb = 0;
  for (int i = 0; i < nmark; i++) bks[nb++] = mark_addr[i];
  if (ds) bks[nb++] = done_addr;
  sym_t *cs = find_sym(checksym);
  if (cs) { check_addr = cs->addr; bks[nb++] = check_addr; } else checking = 1;
  for (int i = 0; i < nb; i++) {
    if (!in_code(bks[i])) continue;
    uint32_t wi = (bks[i] - cbase) >> 1;
    if (code[wi].op != OP_BRK) { brk_orig[wi] = code[wi].op; code[wi].op = OP_BRK; }
  }

  /* reset: the reset vector word holds the address of the startup code */
  uint32_t rv = mem32((uint32_t)dev->reset_addr);
  memset(W, 0, sizeof W);
  W[15] = ram_begin;
  sr = 0;
  pc = rv & 0xFFFFFE;
  if (!in_code(pc)) { fprintf(stderr, "ERROR: bad reset vector 0x%06X\n", rv); return 1; }

  struct timespec t0, t1;
  clock_gettime(CLOCK_MONOTONIC, &t0);
  run();
  clock_gettime(CLOCK_MONOTONIC, &t1);
  double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) * 1e-9;

  int status = 0;
  if (err) { fprintf(stderr, "ERROR: %s at pc=%06X (cycle %llu)\n", errmsg, errpc, (unsigned long long)cyc); status = 1; }
  else if (cyc >= cyc_limit) { fprintf(stderr, "ERROR: cycle limit %llu reached at pc=%06X\n", (unsigned long long)cyc_limit, pc); status = 124; }
  else if (nrdviol || nunimpl || nmisalign) status = 2;
  if (nmisalign) fprintf(stderr, "WARNING: %llu misaligned accesses (address error traps on hardware)\n", (unsigned long long)nmisalign);
  if (nrdviol) fprintf(stderr, "WARNING: %llu reads of never-written RAM\n", (unsigned long long)nrdviol);
  if (nunimpl) fprintf(stderr, "WARNING: %llu accesses of unimplemented data memory\n", (unsigned long long)nunimpl);

  sym_t *rs = find_sym("_result"), *es = find_sym("_expected");
  printf("result=");
  if (rs) printf("%u", dbg_rd8(rs->addr) | dbg_rd8(rs->addr + 1) << 8 | dbg_rd8(rs->addr + 2) << 16 | dbg_rd8(rs->addr + 3) << 24); else printf("?");
  printf(" expected=");
  if (es) printf("%u", dbg_rd8(es->addr) | dbg_rd8(es->addr + 1) << 8 | dbg_rd8(es->addr + 2) << 16 | dbg_rd8(es->addr + 3) << 24); else printf("?");
  printf(" cycles=%llu\n", (unsigned long long)cyc);
  if (stackrep) {
    if (sp_at_check == 0xFFFFFFFF) printf("stack=?\n");
    else {
      uint32_t top = splim_set ? splim + 4 : ram_end;
      uint32_t hi = sp_at_check;
      for (uint32_t a = sp_at_check; a < top && a < ram_end; a++)
        if (!(attr[a] & (A_UNINIT | A_UNIMPL))) hi = a + 1;
      printf("stack=%u (bytes above W15 at %s, W15=0x%06X)\n", (unsigned)(hi - sp_at_check), checksym, (unsigned)sp_at_check);
    }
  }
  for (int i = 0; i < nprints; i++) {
    char nm[256]; int n = 4;
    snprintf(nm, sizeof nm, "%s", prints[i]);
    char *c = strchr(nm, ':');
    if (c) { *c = 0; n = atoi(c + 1); if (n < 1 || n > 8) n = 4; }
    sym_t *p = find_sym(nm);
    const char *label = nm[0] == '_' ? nm + 1 : nm;
    if (!p) { printf("%s=?\n", label); continue; }
    unsigned long long v = 0;
    for (int j = n - 1; j >= 0; j--) v = (v << 8) | dbg_rd8(p->addr + (uint32_t)j);
    printf("%s=%llu\n", label, v);
  }
  for (int i = 0; i < ndumps; i++) {
    char nm[256]; unsigned n = 1, a;
    snprintf(nm, sizeof nm, "%s", dumps[i]);
    char *c = strchr(nm, ':');
    if (c) { *c = 0; n = (unsigned)strtoul(c + 1, NULL, 0); }
    sym_t *p = find_sym(nm);
    if (p) a = p->addr; else if (nm[0] >= '0' && nm[0] <= '9') a = (unsigned)strtoul(nm, NULL, 0);
    else { printf("dump %s: ?\n", nm); continue; }
    printf("dump %s:", nm);
    for (unsigned j = 0; j < n; j++) printf(" %02X", dbg_rd8(a + j));
    printf("\n");
  }
  if (stats)
    fprintf(stderr, "instructions=%llu cycles=%llu time=%.3fs MIPS=%.1f Mcycles/s=%.1f\n",
            (unsigned long long)icount, (unsigned long long)cyc, secs, (double)icount / secs / 1e6,
            (double)cyc / secs / 1e6);
  (void)cur_len; (void)step_ret; (void)bitrev_ea;
#ifdef OPSTATS
  dump_opstats();
#endif
  return status;
}
