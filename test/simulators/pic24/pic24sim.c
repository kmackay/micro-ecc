/*
 * pic24sim - fast, cycle-accurate instruction-set simulator for the 16-bit PIC core
 * (PIC24F/H/E, dsPIC30F, dsPIC33F/E/C), for testing and benchmarking micro-ecc built with XC16
 * or XC-DSC.  See README.md for the model, the timing rules and the validation against MPLAB X's
 * simulator.
 *
 * Build:  cc -O2 -o pic24sim pic24sim.c   (pic24_devices.h must be in the same directory)
 *
 * Usage:  pic24sim [options] prog.elf|prog.hex
 *   -d DEVICE        device, e.g. PIC24FJ1024GB610, dsPIC33EP512MU810 (default PIC24FJ1024GB610)
 *   --mark SYM       print "@SYM <cycles>" every time execution reaches SYM (repeatable)
 *   --done SYM       stop symbol (default _done)
 *   --check-from SYM start the uninitialised-RAM read check at SYM (default _main)
 *   --print SYM[:N]  print the N-byte (default 2) little-endian value of a data symbol at exit
 *   --dump SYM|ADDR:N  hex dump of N data bytes at exit
 *   --mark-regs      also print W0-W3 at each mark
 *   --mdb-compat     reproduce known deviations of MPLAB X's simulator from the datasheets
 *   -l N             cycle limit (default 20e9), exit status 124 when reached
 *   -s               statistics on stderr
 *   -t N             trace the first N instructions to stderr
 * Exit status: 0 ok, 1 error (trap: illegal instruction, address error, stack error, math error,
 * uninitialised W register used as a pointer, execution outside flash), 2 warnings (reads of
 * never-written RAM, unimplemented memory, table writes), 124 cycle limit.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "pic24_devices.h"

#define LIKELY(x) __builtin_expect(!!(x), 1)
#define UNLIKELY(x) __builtin_expect(!!(x), 0)

/* ------------------------------------------------------------------------------------------ */
/* configuration (from the device table)                                                      */

enum { CORE_CLASSIC = 0, CORE_E = 1, CORE_C = 2 };
static int core;          /* CORE_* */
static int has_dsp;       /* dsPIC */
static int eds;           /* DSRPAG/DSWPAG paging (instead of CORCON.PSV + PSVPAG) */
static int eds_autopage;  /* E/C cores: pointer over/underflow at 0x8000 steps DSxPAG (not on
                             classic EDS parts such as PIC24FJ1024GB610: plain 16-bit wrap) */
static uint32_t progend;  /* end of program flash, PC units */
static const char *devname_s;

/* SFR addresses (0 if absent; W registers occupy 0x00-0x1F so 0 is never a valid SFR) */
static uint32_t a_splim, a_acc[6], a_pcl, a_pch, a_tblpag, a_psvpag, a_dsrpag, a_dswpag, a_rcount,
    a_dcount, a_dostartl, a_dostarth, a_doendl, a_doendh, a_sr, a_corcon, a_modcon, a_xmodsrt,
    a_xmodend, a_ymodsrt, a_ymodend, a_xbrev, a_disicnt, a_tmr1, a_pr1, a_t1con;

/* ------------------------------------------------------------------------------------------ */
/* state                                                                                       */

#define A_SPECIAL 1  /* SFR handled in the slow path */
#define A_UNINIT 2   /* RAM never written */
#define A_UNIMPL 4   /* unimplemented */
#define A_SFRX 8     /* non-CPU SFR (E/C cores: +1 cycle on reads) */
#define A_WREG 16    /* W register (memory-mapped) */

static uint8_t *dm;      /* data memory, indexed by physical (EDS) address */
static uint8_t *attr;
static uint32_t dmsize;  /* bytes */
#define WR16(a) (*(uint16_t *)(dm + (a)))
#define W ((uint16_t *)dm)

static uint16_t sr, corcon;
static uint32_t pc;            /* PC of the executing instruction (PC units, even) */
static uint64_t cyc, icount;
/* MPLAB's simulator: an EDS read right after a MOV Ws,[Wd+Slit10] write to EDS costs 1 cycle */
static uint64_t eds_lodw_icount = ~0ULL;
static inline void eds_rd_quirk(uint32_t a) {
  if (UNLIKELY(icount == eds_lodw_icount + 1) && (a & 0x18000) == 0x8000) { cyc++; eds_lodw_icount = ~0ULL; }
}
static uint32_t lastwr;        /* W registers written by the previous instruction (bits 15:0)
                                  and by the one before it (bits 31:16) */
static uint16_t winit;         /* W registers written since reset */
#define cur_pc pc        /* (pc is not advanced until the instruction completes) */

/* SR bits */
#define SR_C 0x0001
#define SR_Z 0x0002
#define SR_OV 0x0004
#define SR_N 0x0008
#define SR_RA 0x0010
#define SR_DC 0x0100
#define SR_DA 0x0200
#define SR_SAB 0x0400
#define SR_OAB 0x0800
#define SR_SB 0x1000
#define SR_SA 0x2000
#define SR_OB 0x4000
#define SR_OA 0x8000
/* CORCON bits */
#define CC_IF 0x0001
#define CC_RND 0x0002
#define CC_PSV 0x0004 /* classic; SFA on E/C */
#define CC_SFA 0x0004
#define CC_ACCSAT 0x0010
#define CC_SATDW 0x0020
#define CC_SATB 0x0040
#define CC_SATA 0x0080
#define CC_US 0x1000  /* classic: US; E/C: US<1:0> = bits 13:12 */

/* program memory */
static uint32_t *pm;          /* 24-bit words, index = PC >> 1 */
static uint8_t *pmset;        /* programmed */
static uint32_t pmwords;      /* number of words in pm[] (covers progend) */
typedef struct { uint32_t pcaddr, val; } xword_t;
static xword_t *xw; static int nxw; /* program words outside user flash (config, IDs) */

/* DSP accumulators (40 bits, sign-extended in int64) */
static int64_t acc[2];

/* loops */
static uint32_t rep_left;     /* remaining iterations of the repeated instruction (incl. current) */
static int loop_active;    /* REPEAT or DO active (rep_left || dolev) */
static int rep_first = 1;  /* 1 except in the 2nd..nth iteration of a REPEAT */
typedef struct { uint32_t start, end; uint16_t count; } dolevel_t;
static dolevel_t dostk[8]; static int dolev;   /* dostk[dolev-1] is the active loop */

/* shadow registers for PUSH.S/POP.S */
static uint16_t sh_w[4], sh_sr;

/* timer 1 */
static uint64_t t1_base_cyc; static uint16_t t1_base_val; static int t1_on;

/* errors / warnings */
static int err; static const char *errmsg = ""; static uint32_t errpc;
static uint64_t nrdviol, nunimpl, ntblwt;
static int checking;
static uint64_t cyc_limit = 20000000000ULL;
static int mdb_compat;
static int mdb_ec;  /* mdb_compat on an E/C core */
static uint64_t trace_n;

static void stop_err(const char *m) {
  if (!err) { err = 1; errmsg = m; errpc = cur_pc; cyc_limit = 0; }
}
#define MAXWARN 20
static void warn_rdviol(uint32_t a) {
  if (!checking) return;
  if (nrdviol++ < MAXWARN)
    fprintf(stderr, "RDVIOL pc=%06X addr=%04X cycle=%llu (read of never-written RAM)\n", cur_pc,
            a, (unsigned long long)cyc);
}
static void warn_unimpl(uint32_t a, int w) {
  if (nunimpl++ < MAXWARN)
    fprintf(stderr, "UNIMPL pc=%06X addr=%04X cycle=%llu (%s of unimplemented data memory)\n",
            cur_pc, a, (unsigned long long)cyc, w ? "write" : "read");
}

/* ------------------------------------------------------------------------------------------ */
/* program memory                                                                              */

static uint32_t pm_read(uint32_t p) { /* p: PC address (even), returns 24-bit word */
  p &= 0xFFFFFE;
  if ((p >> 1) < pmwords) return pm[p >> 1];
  for (int i = 0; i < nxw; i++) if (xw[i].pcaddr == p) return xw[i].val;
  return 0xFFFFFF;
}

/* ------------------------------------------------------------------------------------------ */
/* data memory slow paths                                                                      */

static int psv_penalty(void);

static uint16_t tmr1_value(void) {
  if (!t1_on || cyc < t1_base_cyc) return t1_base_val;
  uint32_t pr = a_pr1 ? WR16(a_pr1) : 0xFFFF;
  uint64_t n = (cyc - t1_base_cyc) + t1_base_val;
  if (pr) n %= (uint64_t)pr + 1;
  return (uint16_t)n;
}

/* Map a data space address (with bit 16 = "unpaged", see ea_unpaged) to a physical address for
   reads (rw=0) or writes (rw=1). Returns -1 for program space (PSV, *pp = PC address, *msb set
   for upper-byte pages) and -2 on error. */
static int64_t map_addr(uint32_t a, int rw, uint32_t *pp, int *msb) {
  if (a & 0x10000) return a & 0xFFFF;
  if (a < 0x8000) return a;
  if (eds) {
    uint32_t page = rw ? (WR16(a_dswpag) & 0x1FF) : (WR16(a_dsrpag) & 0x3FF);
    if (page == 0) { stop_err("address error trap (EDS access with DSxPAG = 0)"); return -2; }
    if (page & 0x200) {
      *pp = ((page & 0xFF) << 15) | (a & 0x7FFE);
      *msb = (page & 0x100) != 0;
      return -1;
    }
    return ((int64_t)page << 15) | (a & 0x7FFF);
  }
  if (corcon & CC_PSV) {
    *pp = ((uint32_t)(WR16(a_psvpag) & 0xFF) << 15) | (a & 0x7FFE);
    *msb = 0;
    return -1;
  }
  return a;
}

static uint16_t sfr_read(uint32_t a) {
  if (a == a_sr) return sr;
  if (a == a_corcon) return corcon;
  if (a == a_tmr1) return tmr1_value();
  if (a == a_pcl) return (uint16_t)(cur_pc + 2);
  if (a == a_pch) return (uint16_t)((cur_pc + 2) >> 16);
  if (a_acc[0] && a >= a_acc[0] && a < a_acc[0] + 12) {
    int i = (a - a_acc[0]) / 6, part = ((a - a_acc[0]) % 6) / 2;
    uint64_t v = (uint64_t)acc[i];
    if (part == 0) return (uint16_t)v;
    if (part == 1) return (uint16_t)(v >> 16);
    return (uint16_t)(int16_t)(int8_t)(v >> 32);
  }
  return WR16(a);
}

static void sfr_write16(uint32_t a, uint16_t v) {
  if (a == a_sr) {
    /* RA/DA and (dsPIC) OA/OB/OAB, which reflect the accumulators, are read-only */
    uint16_t ro = (uint16_t)(SR_RA | SR_DA | SR_OA | SR_OB | SR_OAB);
    sr = (uint16_t)((sr & ro) | (v & ~ro));
    return;
  }
  if (a == a_corcon) {
    uint16_t ro = (core == CORE_CLASSIC) ? 0x0F00 : 0x0F04; /* DL (and SFA) are read-only */
    corcon = (uint16_t)((corcon & ro) | (v & ~ro));
    return;
  }
  if (a == a_dsrpag) { if (v & 0x3FF) WR16(a) = v & 0x3FF; return; }
  if (a == a_dswpag) { if (v & 0x1FF) WR16(a) = v & 0x1FF; return; }
  if (a == a_tblpag) { WR16(a) = v & 0xFF; return; }
  if (a == a_psvpag) { WR16(a) = v & 0xFF; return; }
  if (a == a_splim) { WR16(a) = v & 0xFFFE; return; }
  /* the timer does not count in the cycle after a TMR1 write / TON being set (MPLAB sim) */
  if (a == a_tmr1) { t1_base_val = v; t1_base_cyc = cyc + 1; return; }
  if (a == a_t1con) {
    int on = (v >> 15) & 1;
    if (on && !t1_on) { t1_base_cyc = cyc + 1; }
    if (!on && t1_on) { t1_base_val = tmr1_value(); }
    t1_on = on;
    WR16(a) = v;
    return;
  }
  if (a_acc[0] && a >= a_acc[0] && a < a_acc[0] + 12) {
    int i = (a - a_acc[0]) / 6, part = ((a - a_acc[0]) % 6) / 2;
    uint64_t x = (uint64_t)acc[i];
    if (part == 0) x = (x & ~0xFFFFULL) | v;
    else if (part == 1) x = (x & ~0xFFFF0000ULL) | ((uint64_t)v << 16);
    else x = (x & 0xFFFFFFFFULL) | ((uint64_t)(v & 0xFF) << 32);
    acc[i] = ((int64_t)(x << 24)) >> 24;
    return;
  }
  WR16(a) = v;
}

static uint16_t rd16_slow(uint32_t a) {
  uint32_t p; int msb;
  int64_t ph = map_addr(a, 0, &p, &msb);
  if (ph == -2) return 0;
  if (ph == -1) {
    cyc += psv_penalty();
    uint32_t w = pm_read(p);
    return msb ? (uint16_t)((w >> 16) & 0xFF) : (uint16_t)w;
  }
  if ((uint64_t)ph + 1 >= dmsize) { warn_unimpl((uint32_t)ph, 0); return 0; }
  eds_rd_quirk(a);
  uint8_t at = attr[ph] | attr[ph + 1];
  if (!at) return WR16(ph);
  if (at & A_UNIMPL) { warn_unimpl((uint32_t)ph, 0); return 0; }
  if (at & A_UNINIT) warn_rdviol((uint32_t)ph);
  if ((at & A_SFRX) && !mdb_compat) { /* E/C: read of a non-CPU SFR: 1 extra cycle (after the read) */
    uint16_t v = (at & A_SPECIAL) ? sfr_read((uint32_t)ph) : WR16(ph);
    cyc += 1;
    return v;
  }
  if (at & A_SPECIAL) return sfr_read((uint32_t)ph);
  return WR16(ph);
}

static uint8_t rd8_slow(uint32_t a) {
  uint32_t p; int msb;
  int64_t ph = map_addr(a, 0, &p, &msb);
  if (ph == -2) return 0;
  if (ph == -1) {
    cyc += psv_penalty();
    uint32_t w = pm_read(p);
    if (msb) return (a & 1) ? 0 : (uint8_t)(w >> 16);
    return (uint8_t)(w >> ((a & 1) * 8));
  }
  if ((uint64_t)ph >= dmsize) { warn_unimpl((uint32_t)ph, 0); return 0; }
  eds_rd_quirk(a);
  uint8_t at = attr[ph];
  if (!at) return dm[ph];
  if (at & A_UNIMPL) { warn_unimpl((uint32_t)ph, 0); return 0; }
  if (at & A_UNINIT) warn_rdviol((uint32_t)ph);
  uint8_t r;
  if (at & A_SPECIAL) { uint16_t v = sfr_read((uint32_t)(ph & ~1)); r = (uint8_t)(v >> ((ph & 1) * 8)); }
  else r = dm[ph];
  if ((at & A_SFRX) && !mdb_compat) cyc += 1;
  return r;
}

static void wr16_slow(uint32_t a, uint16_t v) {
  uint32_t p; int msb;
  int64_t ph = map_addr(a, 1, &p, &msb);
  if (ph == -2) return;
  if (ph == -1) { stop_err("address error trap (write to program space)"); return; }
  if ((uint64_t)ph + 1 >= dmsize) { warn_unimpl((uint32_t)ph, 1); return; }
  uint8_t at = attr[ph] | attr[ph + 1];
  if (at & A_UNIMPL) { warn_unimpl((uint32_t)ph, 1); return; }
  if (at & A_UNINIT) { attr[ph] &= ~A_UNINIT; attr[ph + 1] &= ~A_UNINIT; }
  if (at & A_WREG) { int r = (int)(ph >> 1); winit |= 1u << r; lastwr |= 1u << r; }
  if (at & A_SPECIAL) { sfr_write16((uint32_t)ph, v); return; }
  WR16(ph) = v;
}

static void wr8_slow(uint32_t a, uint8_t v) {
  uint32_t p; int msb;
  int64_t ph = map_addr(a, 1, &p, &msb);
  if (ph == -2) return;
  if (ph == -1) { stop_err("address error trap (write to program space)"); return; }
  if ((uint64_t)ph >= dmsize) { warn_unimpl((uint32_t)ph, 1); return; }
  uint8_t at = attr[ph];
  if (at & A_UNIMPL) { warn_unimpl((uint32_t)ph, 1); return; }
  if (at & A_UNINIT) attr[ph] &= ~A_UNINIT;
  if (at & A_WREG) { int r = (int)(ph >> 1); winit |= 1u << r; lastwr |= 1u << r; }
  if (at & A_SPECIAL) {
    uint32_t wa = (uint32_t)(ph & ~1);
    uint16_t old = sfr_read(wa);
    uint16_t nv = (ph & 1) ? (uint16_t)((old & 0x00FF) | (v << 8)) : (uint16_t)((old & 0xFF00) | v);
    sfr_write16(wa, nv);
    return;
  }
  dm[ph] = v;
}

static inline uint16_t rd16(uint32_t a) {
  if (UNLIKELY(a & 1)) { stop_err("address error trap (misaligned word read)"); return 0; }
  /* Both bytes' attributes must be clear (e.g. a word whose high byte was never written). */
  if (LIKELY((a & ~0x10000u) < 0x8000 && !(attr[a & 0x7FFF] | attr[(a & 0x7FFF) + 1])))
    return WR16(a & 0x7FFF);
  return rd16_slow(a);
}
static inline uint8_t rd8(uint32_t a) {
  if (LIKELY((a & ~0x10000u) < 0x8000 && !attr[a & 0x7FFF])) return dm[a & 0x7FFF];
  return rd8_slow(a);
}
static inline void wr16(uint32_t a, uint16_t v) {
  if (UNLIKELY(a & 1)) { stop_err("address error trap (misaligned word write)"); return; }
  if (LIKELY((a & ~0x10000u) < 0x8000 && !(attr[a & 0x7FFF] | attr[(a & 0x7FFF) + 1]))) {
    WR16(a & 0x7FFF) = v;
    return;
  }
  wr16_slow(a, v);
}
static inline void wr8(uint32_t a, uint8_t v) {
  if (LIKELY((a & ~0x10000u) < 0x8000 && !attr[a & 0x7FFF])) { dm[a & 0x7FFF] = v; return; }
  wr8_slow(a, v);
}
/* debugger-style read without side effects */
static uint16_t dbg_rd16(uint32_t a) {
  if (a + 1 >= dmsize) return 0;
  if (attr[a] & A_SPECIAL) {
    if (a == a_sr) return sr;
    if (a == a_corcon) return corcon;
  }
  return WR16(a);
}

/* PSV read penalty (extra cycles for a data read from program space), charged once per
   instruction: 1 for MOV-class instructions, 2 for the others (dsPIC33F FRM 4.5.3; the per-
   instruction value is set by the decoder).  In a REPEAT loop of two or more iterations the first
   iteration costs 2, the middle ones nothing and the last the normal penalty. */
static int cur_psv(void);
static int rep_multi, rep_last;
static uint64_t psv_icount = ~0ULL;  /* icount of the instruction already charged */
static int psv_penalty(void) {
  if (psv_icount == icount) return 0;
  psv_icount = icount;
  int psv_cur = cur_psv();
  if (rep_multi) { if (rep_first) return 2; if (rep_last) return psv_cur; return 0; }
  return psv_cur;
}

/* ------------------------------------------------------------------------------------------ */
/* effective addresses                                                                         */

static uint32_t unpaged[16];  /* 0x10000 for W14/W15 when CORCON.SFA = 1 (E/C), else 0 */
static void update_sfa(void) {
  /* W15 is never subject to EDS paging; W14 neither while a stack frame is active (SFA = 1) */
  unpaged[15] = eds ? 0x10000 : 0;
  unpaged[14] = (core != CORE_CLASSIC && eds && (corcon & CC_SFA)) ? 0x10000 : 0;
}

static uint16_t eds_wrap(uint16_t o, uint16_t n, int delta, int isw) {
  uint32_t ra = isw ? a_dswpag : a_dsrpag;
  uint16_t pg = WR16(ra);
  if (delta > 0) { /* overflow */
    if (isw) { if (pg >= 1 && pg < 0x1FF) { WR16(ra) = pg + 1; return n | 0x8000; } return n; }
    if ((pg >= 1 && pg < 0x1FF) || (pg >= 0x200 && pg < 0x2FF) || (pg >= 0x300 && pg < 0x3FF)) {
      WR16(ra) = pg + 1; return n | 0x8000;
    }
    if (pg == 0x2FF) { WR16(ra) = 0x300; return n | 0x8000; }
    return n;
  } else {         /* underflow */
    if (isw) { if (pg > 1 && pg <= 0x1FF) { WR16(ra) = pg - 1; return n | 0x8000; } return n; }
    if ((pg > 1 && pg <= 0x1FF) || (pg > 0x200 && pg <= 0x2FF) || (pg > 0x300 && pg <= 0x3FF)) {
      WR16(ra) = pg - 1; return n | 0x8000;
    }
    if (pg == 0x300) { WR16(ra) = 0x2FF; return n | 0x8000; }
    return n;
  }
  (void)o;
}

static inline void modify(int r, int delta, int isw) {
  uint16_t o = W[r], n = (uint16_t)(o + delta);
  if (UNLIKELY(((o ^ n) & o & 0x8000) && eds_autopage)) n = eds_wrap(o, n, delta, isw);
  W[r] = n;
}

static inline void chk_ptr(int r) {
  if (UNLIKELY(!((winit >> r) & 1))) stop_err("uninitialized W register used as an address pointer");
}

/* EA for P/G (source) mode m on register r (wb: offset register for mode 6); sz = 1 or 2 */
static inline uint32_t ea_src(int m, int r, int wb, int sz) {
  uint32_t a;
  chk_ptr(r);
  switch (m) {
    case 1: return W[r] | unpaged[r];
    case 2: a = W[r]; modify(r, -sz, 0); return a | unpaged[r];
    case 3: a = W[r]; modify(r, sz, 0); return a | unpaged[r];
    case 4: modify(r, -sz, 0); return W[r] | unpaged[r];
    case 5: modify(r, sz, 0); return W[r] | unpaged[r];
    default: chk_ptr(wb); return (uint16_t)(W[r] + W[wb]) | unpaged[r];
  }
}
static inline uint32_t ea_dst(int m, int r, int wb, int sz) {
  uint32_t a;
  chk_ptr(r);
  switch (m) {
    case 1: return W[r] | unpaged[r];
    case 2: a = W[r]; modify(r, -sz, 1); return a | unpaged[r];
    case 3: a = W[r]; modify(r, sz, 1); return a | unpaged[r];
    case 4: modify(r, -sz, 1); return W[r] | unpaged[r];
    case 5: modify(r, sz, 1); return W[r] | unpaged[r];
    default: chk_ptr(wb); return (uint16_t)(W[r] + W[wb]) | unpaged[r];
  }
}

static inline uint16_t get_src(int m, int r, int wb, int b) {
  if (m == 0) return b ? (W[r] & 0xFF) : W[r];
  uint32_t a = ea_src(m, r, wb, b ? 1 : 2);
  return b ? rd8(a) : rd16(a);
}
static inline void put_dst(int m, int r, int wb, int b, uint16_t v) {
  if (m == 0) {
    if (b) W[r] = (uint16_t)((W[r] & 0xFF00) | (v & 0xFF)); else W[r] = v;
    winit |= 1u << r;
    return;
  }
  uint32_t a = ea_dst(m, r, wb, b ? 1 : 2);
  if (b) wr8(a, (uint8_t)v); else wr16(a, v);
}
static inline void setw(int r, uint16_t v) { W[r] = v; winit |= 1u << r; }

/* ------------------------------------------------------------------------------------------ */
/* ALU                                                                                         */

static int dc_word_hb = 0x100;  /* DC from bit 7 for words (PRM); 0x10 (bit 3) in MPLAB's sim */
static inline uint16_t alu_add(uint32_t a, uint32_t b, uint32_t c, int byte, int stickyz) {
  uint32_t msk = byte ? 0xFF : 0xFFFF, sb = byte ? 0x80 : 0x8000, hb = byte ? 0x10 : (uint32_t)dc_word_hb;
  a &= msk; b &= msk;
  uint32_t r = a + b + c, res = r & msk;
  uint16_t f = 0;
  if (r > msk) f |= SR_C;
  if (((a & (hb - 1)) + (b & (hb - 1)) + c) & hb) f |= SR_DC;
  if ((~(a ^ b) & (a ^ res)) & sb) f |= SR_OV;
  if (res & sb) f |= SR_N;
  if (res == 0) f |= stickyz ? (sr & SR_Z) : SR_Z;
  sr = (uint16_t)((sr & ~(SR_C | SR_DC | SR_OV | SR_N | SR_Z)) | f);
  return (uint16_t)res;
}
/* a - b - !c */
#define ALU_SUB(a, b, c, byte, sz) alu_add((a), ~(uint32_t)(b), (c), (byte), (sz))
static inline void flags_nz(uint32_t res, int byte) {
  uint16_t f = 0;
  if (byte) { res &= 0xFF; if (res & 0x80) f |= SR_N; } else { res &= 0xFFFF; if (res & 0x8000) f |= SR_N; }
  if (!res) f |= SR_Z;
  sr = (uint16_t)((sr & ~(SR_N | SR_Z)) | f);
}

enum { AL_ADD, AL_ADDC, AL_SUB, AL_SUBB, AL_SUBR, AL_SUBBR, AL_AND, AL_IOR, AL_XOR };
static inline uint16_t alu2(int op, uint32_t a, uint32_t b, int byte) {
  /* a = first operand (Wb / f), b = second (Ws / lit / WREG) */
  switch (op) {
    case AL_ADD: return alu_add(a, b, 0, byte, 0);
    case AL_ADDC: return alu_add(a, b, sr & SR_C, byte, 1);
    case AL_SUB: return ALU_SUB(a, b, 1, byte, 0);
    case AL_SUBB: return ALU_SUB(a, b, sr & SR_C, byte, 1);
    case AL_SUBR: return ALU_SUB(b, a, 1, byte, 0);
    case AL_SUBBR: return ALU_SUB(b, a, sr & SR_C, byte, 1);
    case AL_AND: { uint16_t r = (uint16_t)(a & b); flags_nz(r, byte); return r; }
    case AL_IOR: { uint16_t r = (uint16_t)(a | b); flags_nz(r, byte); return r; }
    default: { uint16_t r = (uint16_t)(a ^ b); flags_nz(r, byte); return r; }
  }
}

enum { UN_INC, UN_INC2, UN_DEC, UN_DEC2, UN_NEG, UN_COM, UN_SL, UN_LSR, UN_ASR, UN_RLNC, UN_RLC,
       UN_RRNC, UN_RRC };
static inline uint16_t alu1(int op, uint32_t v, int byte) {
  uint32_t msk = byte ? 0xFF : 0xFFFF, sb = byte ? 0x80 : 0x8000;
  uint32_t r;
  v &= msk;
  switch (op) {
    case UN_INC: return alu_add(v, 1, 0, byte, 0);
    case UN_INC2: return alu_add(v, 2, 0, byte, 0);
    case UN_DEC: return ALU_SUB(v, 1, 1, byte, 0);
    case UN_DEC2: return ALU_SUB(v, 2, 1, byte, 0);
    case UN_NEG: return ALU_SUB(0, v, 1, byte, 0);
    case UN_COM: r = ~v & msk; flags_nz(r, byte); return (uint16_t)r;
    case UN_SL: r = (v << 1) & msk; sr = (uint16_t)((sr & ~SR_C) | ((v & sb) ? SR_C : 0)); flags_nz(r, byte); return (uint16_t)r;
    case UN_LSR: r = v >> 1; sr = (uint16_t)((sr & ~SR_C) | (v & 1)); flags_nz(r, byte); return (uint16_t)r;
    case UN_ASR: r = (v >> 1) | (v & sb); sr = (uint16_t)((sr & ~SR_C) | (v & 1)); flags_nz(r, byte); return (uint16_t)r;
    case UN_RLNC: r = ((v << 1) | (v & sb ? 1 : 0)) & msk; flags_nz(r, byte); return (uint16_t)r;
    case UN_RLC: r = ((v << 1) | (sr & SR_C)) & msk; sr = (uint16_t)((sr & ~SR_C) | ((v & sb) ? SR_C : 0)); flags_nz(r, byte); return (uint16_t)r;
    case UN_RRNC: r = (v >> 1) | ((v & 1) ? sb : 0); flags_nz(r, byte); return (uint16_t)r;
    default: r = (v >> 1) | ((sr & SR_C) ? sb : 0); sr = (uint16_t)((sr & ~SR_C) | (v & 1)); flags_nz(r, byte); return (uint16_t)r;
  }
}

/* ------------------------------------------------------------------------------------------ */
/* predecoded instructions                                                                     */

enum {
  OP_ILL, OP_UNPROG, OP_BRK, OP_NOP,
  OP_ALU_F, OP_ALU_LW, OP_ALU_3, OP_UN_F, OP_UN_W, OP_SET_F, OP_SET_W, OP_SET_WREG,
  OP_MOV_GH, OP_MOV_FW, OP_MOV_WF, OP_MOV_LOS, OP_MOV_LOD, OP_MOV_LIT, OP_MOV_LITB, OP_MOV_F,
  OP_MOV_WREGF, OP_MOVD_S, OP_MOVD_D,
  OP_SWAP, OP_EXCH, OP_DAW, OP_SE, OP_ZE, OP_FF1L, OP_FF1R, OP_FBCL,
  OP_BIT_W, OP_BIT_F, OP_BTST_W, OP_BTST_F, OP_BTSTS_W, OP_BTSTS_F, OP_BTSTWB, OP_BSW,
  OP_BTSKIP_W, OP_BTSKIP_F, OP_SHIFTN,
  OP_CP_F, OP_CP_W, OP_CP0_W, OP_CPS, OP_CPBR,
  OP_MUL, OP_MULW, OP_MUL_F, OP_DIV, OP_DIVF,
  OP_BRA, OP_BCC, OP_BRA_W, OP_CALL, OP_CALL_W, OP_CALL_L, OP_GOTO, OP_GOTO_W, OP_GOTO_L,
  OP_RCALL, OP_RCALL_W, OP_RETURN, OP_RETLW, OP_RETFIE, OP_REPEAT, OP_DO,
  OP_PUSH_F, OP_POP_F, OP_LNK, OP_ULNK, OP_PUSHS, OP_POPS,
  OP_TBLRD, OP_TBLWT, OP_DISI, OP_CLRWDT, OP_PWRSAV, OP_RESET, OP_MOVPAG, OP_BREAK,
  OP_DSPMAC, OP_DSPCLR, OP_MOVSAC, OP_ED, OP_LAC, OP_SAC, OP_SFTAC, OP_ADDAC, OP_ADDWAC,
  OP_MULACC, OP_BFEXT, OP_BFINS,
  NOPS
};
static const char *const opnames[NOPS] = {
  "illegal", "unprogrammed", "brk", "nop",
  "alu f", "alu #lit,Wn", "alu Wb,Ws,Wd", "unary f", "unary Ws,Wd", "clr/setm f", "clr/setm Wd",
  "clr/setm WREG", "mov Ws,Wd", "mov f,Wn", "mov Wn,f", "mov [Ws+lit],Wd", "mov Ws,[Wd+lit]",
  "mov #lit,Wn", "mov.b #lit,Wn", "mov f", "mov WREG,f", "mov.d src", "mov.d dst",
  "swap", "exch", "daw", "se", "ze", "ff1l", "ff1r", "fbcl",
  "bset/bclr/btg Ws", "bset/bclr/btg f", "btst Ws", "btst f", "btsts Ws", "btsts f", "btst Ws,Wb",
  "bsw", "btss/btsc Ws", "btss/btsc f", "shift n",
  "cp f", "cp Wb", "cp0 Ws", "cps", "cpb branch",
  "mul", "mulw", "mul f", "div", "divf",
  "bra", "bra cc", "bra Wn", "call", "call Wn", "call.l", "goto", "goto Wn", "goto.l",
  "rcall", "rcall Wn", "return", "retlw", "retfie", "repeat", "do",
  "push f", "pop f", "lnk", "ulnk", "push.s", "pop.s",
  "tblrd", "tblwt", "disi", "clrwdt", "pwrsav", "reset", "movpag", "break",
  "mac/mpy/msc", "clr acc", "movsac", "ed/edac", "lac", "sac", "sftac", "add/sub/neg acc",
  "add Ws,acc", "mul acc", "bfext", "bfins"};

typedef struct {
  uint8_t op, b;       /* handler, byte mode */
  uint8_t sm, sr, dm, dr, wb; /* source mode/reg, dest mode/reg, base register */
  uint8_t sub;         /* ALU op / condition / variant */
  uint8_t cyc;         /* base cycles */
  uint8_t x;           /* misc flags */
  uint8_t psv;         /* extra cycles for a PSV (program space) data read */
  uint8_t keepwr;      /* bit 0: invisible to the RAW-stall tracking (keeps the previous writer);
                          bit 1: a RAW stall costs 2 cycles */
  uint16_t rmask;      /* registers used as source EA pointers (RAW stall detection) */
  uint16_t wmask;      /* registers written */
  int32_t k;           /* literal / file address / target / offset */
  int32_t k2;
} ins_t;

static ins_t *code;
static int cur_psv(void) { return code[pc >> 1].psv; }
static uint8_t *brk_orig;
static uint32_t done_addr = 0xFFFFFFFF, check_addr = 0xFFFFFFFF;
#define MAXMARK 512
static uint32_t mark_addr[MAXMARK]; static const char *mark_name[MAXMARK]; static int nmark;

static inline int sext(uint32_t v, int bits) { return (int)(v << (32 - bits)) >> (32 - bits); }

static int insn_words(uint32_t w) { /* number of words of the instruction starting with w */
  uint32_t hi = w >> 16;
  if (hi == 0x02 || hi == 0x04) return 2;              /* CALL, GOTO */
  if (hi == 0x08 && has_dsp) return 2;                 /* DO */
  if (hi == 0x0A && core == CORE_C) return 2;          /* BFEXT/BFINS */
  return 1;
}

/* source-pointer masks */
static uint16_t pmask(int m, int r, int wb) {
  if (m == 0) return 0;
  if (m == 6) return (uint16_t)((1u << r) | (1u << wb));
  return (uint16_t)(1u << r);
}
/* destination write masks: direct write or pre/post-modified pointer */
static uint16_t qmask(int m, int r) {
  if (m == 0) return (uint16_t)(1u << r);
  if (m >= 2 && m <= 5) return (uint16_t)(1u << r);
  return 0;
}
static __attribute__((unused)) uint16_t pmodmask(int m, int r) { /* source pointer modification (not a "write" for stalls) */
  (void)m; (void)r; return 0;
}

#define FCORE (core == CORE_CLASSIC)
#define ECORE (core != CORE_CLASSIC)

static void decode(uint32_t i) {
  ins_t *d = &code[i];
  memset(d, 0, sizeof *d);
  d->cyc = 1;
  d->psv = 2;
  if (!pmset[i]) { d->op = OP_UNPROG; return; }
  uint32_t w = pm[i], w2 = (i + 1 < pmwords) ? pm[i + 1] : 0;
  uint32_t hi = w >> 16;
  int B = (w >> 14) & 1;
  int pp = (w >> 4) & 7, ss = w & 15, qq = (w >> 11) & 7, dd = (w >> 7) & 15, ww = (w >> 15) & 15;
  int bra_extra = ECORE ? 3 : 1;   /* extra cycles of a taken branch */
  int jmp_cyc = ECORE ? 4 : 2;     /* BRA/CALL/GOTO/RCALL */
  int ret_cyc = ECORE ? 6 : 3;
  d->op = OP_ILL;
  d->k2 = bra_extra;
  switch (hi) {
    case 0x00: d->op = OP_NOP; break;
    case 0x01: {
      uint32_t lo = w & 0xFFF0;
      if (FCORE) {
        if (lo == 0x0000) { d->op = OP_CALL_W; d->sr = ss; d->cyc = 2; }
        else if (lo == 0x2000) { d->op = OP_RCALL_W; d->sr = ss; d->cyc = 2; }
        else if (lo == 0x4000) { d->op = OP_GOTO_W; d->sr = ss; d->cyc = 2; }
        else if (lo == 0x6000) { d->op = OP_BRA_W; d->sr = ss; d->cyc = 2; }
      } else {
        if (lo == 0x0000) { d->op = OP_CALL_W; d->sr = ss; d->cyc = 4; }
        else if (lo == 0x0200) { d->op = OP_RCALL_W; d->sr = ss; d->cyc = 4; }
        else if (lo == 0x0400) { d->op = OP_GOTO_W; d->sr = ss; d->cyc = 4 + mdb_compat; } /* mdb: 5 */
        else if (lo == 0x0600) { d->op = OP_BRA_W; d->sr = ss; d->cyc = 4; }
        else if ((w & 0x8670) == 0x8000) { d->op = OP_CALL_L; d->sr = ss; d->wb = ww; d->cyc = 4; }
        else if ((w & 0x8670) == 0x8400) { d->op = OP_GOTO_L; d->sr = ss; d->wb = ww; d->cyc = 4 + mdb_compat; }
      }
      if (d->op == OP_CALL_W || d->op == OP_RCALL_W || d->op == OP_CALL_L) d->wmask = 1u << 15;
      break;
    }
    case 0x02: d->op = OP_CALL; d->k = (int32_t)((w & 0xFFFE) | ((w2 & 0x7F) << 16)); d->cyc = jmp_cyc; d->wmask = 1u << 15; break;
    case 0x04: d->op = OP_GOTO; d->k = (int32_t)((w & 0xFFFE) | ((w2 & 0x7F) << 16)); d->cyc = jmp_cyc; break;
    case 0x05: d->op = OP_RETLW; d->b = B; d->k = (w >> 4) & 0x3FF; d->dr = ss; d->cyc = ret_cyc; d->wmask = 1u << ss; d->rmask = 1u << 15; break;
    case 0x06:
      /* returns pop W15 as a source pointer: not a register write for RAW stalls */
      if (w == 0x060000) { d->op = OP_RETURN; d->cyc = ret_cyc; d->rmask = 1u << 15; }
      else if (w == 0x064000) { d->op = OP_RETFIE; d->cyc = ret_cyc; d->rmask = 1u << 15; }
      break;
    case 0x07: d->op = OP_RCALL; d->k = (int32_t)((2 * i + 2 + 2 * sext(w & 0xFFFF, 16)) & 0xFFFFFE); d->cyc = jmp_cyc; d->wmask = 1u << 15; break;
    case 0x08:
      if (!has_dsp) break;
      d->op = OP_DO; d->cyc = 2;
      if ((w & 0xFFF0) == 0x8000) { d->sub = 1; d->sr = ss; }
      else if (FCORE && !(w & 0xC000)) { d->sub = 0; d->k = w & 0x3FFF; }
      else if (ECORE && !(w & 0x8000)) { d->sub = 0; d->k = w & 0x7FFF; }
      else { d->op = OP_ILL; break; }
      d->k2 = (int32_t)((2 * i + 4 + 2 * sext(w2 & 0xFFFF, 16)) & 0xFFFFFE); /* DOEND */
      break;
    case 0x09:
      d->op = OP_REPEAT;
      if ((w & 0xFFF0) == 0x8000) { d->sub = 1; d->sr = ss; }
      else if (FCORE && !(w & 0xC000)) d->k = w & 0x3FFF;
      else if (ECORE && !(w & 0x8000)) d->k = w & 0x7FFF;
      else d->op = OP_ILL;
      break;
    case 0x0A: {
      /* dsPIC33C bit-field extract/insert (2 words): word1 <3:0> = lsb, <7:4> = msb,
         <11:8> = Wb, <14:13> = form; word2 <6:0> = Ws (ppp ssss), <15:0> = f, <15:8> = lit8 */
      if (core != CORE_C) break;
      int form = (w >> 13) & 7, lsb = w & 15, msb = (w >> 4) & 15;
      if (msb < lsb) break;
      d->k2 = (int32_t)(lsb | (msb << 4)); d->wb = (w >> 8) & 15; d->cyc = 2;
      d->sm = (w2 >> 4) & 7; d->sr = w2 & 15;
      if (form == 4) { d->op = OP_BFEXT; d->x = 0; d->wmask = 1u << d->wb; d->rmask = pmask(d->sm, d->sr, 0); }
      else if (form == 5) { d->op = OP_BFEXT; d->x = 1; d->k = w2 & 0xFFFE; d->wmask = 1u << d->wb; }
      else if (form == 0) { d->op = OP_BFINS; d->x = 0; d->rmask = pmask(d->sm, d->sr, 0); d->wmask = qmask(d->sm, d->sr); }
      else if (form == 1) { d->op = OP_BFINS; d->x = 1; d->k = w2 & 0xFFFE; }
      else if (form == 2) { d->op = OP_BFINS; d->x = 2; d->k = (w2 >> 8) & 0xFF; d->rmask = pmask(d->sm, d->sr, 0); d->wmask = qmask(d->sm, d->sr); }
      if (d->sm >= 6) d->op = OP_ILL;
      break;
    }
    case 0x0C: case 0x0D: case 0x0E: case 0x0F:
      if (!has_dsp) break;
      d->op = OP_BCC; d->sub = (uint8_t)(16 + (hi - 0x0C)); /* OA, OB, SA, SB */
      d->k = (int32_t)((2 * i + 2 + 2 * sext(w & 0xFFFF, 16)) & 0xFFFFFE);
      break;
    case 0x10: case 0x11: case 0x12: case 0x13: case 0x14: case 0x15: case 0x16: case 0x17:
    case 0x18: case 0x19: case 0x1A: case 0x1B: case 0x1C: case 0x1D: case 0x1E: case 0x1F:
    case 0x40: case 0x41: case 0x42: case 0x43: case 0x44: case 0x45: case 0x46: case 0x47:
    case 0x48: case 0x49: case 0x4A: case 0x4B: case 0x4C: case 0x4D: case 0x4E: case 0x4F:
    case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57:
    case 0x58: case 0x59: case 0x5A: case 0x5B: case 0x5C: case 0x5D: case 0x5E: case 0x5F:
    case 0x60: case 0x61: case 0x62: case 0x63: case 0x64: case 0x65: case 0x66: case 0x67:
    case 0x68: case 0x69: case 0x6A: case 0x6B: case 0x6C: case 0x6D: case 0x6E: case 0x6F:
    case 0x70: case 0x71: case 0x72: case 0x73: case 0x74: case 0x75: case 0x76: case 0x77: {
      static const uint8_t m[16] = {0, 0, AL_SUBR, AL_SUBBR, 0, 0, 0, 0,
                                    AL_ADD, AL_ADDC, AL_SUB, AL_SUBB, AL_AND, AL_XOR, AL_IOR, 0};
      d->op = OP_ALU_3; d->sub = m[hi >> 3]; d->b = B; d->wb = ww;
      d->dm = qq; d->dr = dd;
      if (qq >= 6) { d->op = OP_ILL; break; }
      if ((pp & 6) == 6) { d->sm = 7; d->k = w & 0x1F; } /* literal */
      else { d->sm = pp; d->sr = ss; d->rmask = pmask(pp, ss, 0); }
      d->wmask = qmask(qq, dd);
      break;
    }
    case 0x20: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25: case 0x26: case 0x27:
    case 0x28: case 0x29: case 0x2A: case 0x2B: case 0x2C: case 0x2D: case 0x2E: case 0x2F:
      d->op = OP_MOV_LIT; d->k = (w >> 4) & 0xFFFF; d->dr = ss; d->wmask = 1u << ss; break;
    case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35: case 0x36: case 0x37:
    case 0x38: case 0x39: case 0x3A: case 0x3B: case 0x3C: case 0x3D: case 0x3E:
      d->k = (int32_t)((2 * i + 2 + 2 * sext(w & 0xFFFF, 16)) & 0xFFFFFE);
      if (hi == 0x37) { d->op = OP_BRA; d->cyc = jmp_cyc; }
      else { d->op = OP_BCC; d->sub = (uint8_t)(hi & 15); }
      break;
    case 0x78: case 0x79: case 0x7A: case 0x7B: case 0x7C: case 0x7D: case 0x7E: case 0x7F:
      d->op = OP_MOV_GH; d->b = B; d->sm = pp; d->sr = ss; d->dm = qq; d->dr = dd; d->wb = ww;
      if (pp == 7 || qq == 7) { d->op = OP_ILL; break; }
      d->rmask = pmask(pp, ss, ww);
      d->wmask = qmask(qq, dd);
      break;
    case 0x80: case 0x81: case 0x82: case 0x83: case 0x84: case 0x85: case 0x86: case 0x87:
      d->op = OP_MOV_FW; d->k = (int32_t)(((w >> 4) & 0x7FFF) << 1); d->dr = ss; d->wmask = 1u << ss; break;
    case 0x88: case 0x89: case 0x8A: case 0x8B: case 0x8C: case 0x8D: case 0x8E: case 0x8F:
      d->op = OP_MOV_WF; d->k = (int32_t)(((w >> 4) & 0x7FFF) << 1); d->sr = ss; break;
    case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97:
    case 0x98: case 0x99: case 0x9A: case 0x9B: case 0x9C: case 0x9D: case 0x9E: case 0x9F: {
      int lit = sext((uint32_t)((((w >> 15) & 15) << 6) | (((w >> 11) & 7) << 3) | ((w >> 4) & 7)), 10);
      d->b = B; d->k = B ? lit : 2 * lit;
      if (hi < 0x98) { d->op = OP_MOV_LOS; d->sr = ss; d->dr = dd; d->rmask = 1u << ss; d->wmask = 1u << dd; }
      else { d->op = OP_MOV_LOD; d->sr = ss; d->dr = dd; }
      break;
    }
    case 0xA0: case 0xA1: case 0xA2:  /* BSET/BCLR/BTG Ws */
      d->op = OP_BIT_W; d->sub = (uint8_t)(hi - 0xA0); d->sm = pp; d->sr = ss;
      d->b = (w >> 10) & 1;
      d->k = d->b ? ((w >> 12) & 7) : ((w >> 12) & 15);
      if (w & 0x0380) { d->op = OP_ILL; break; }
      d->rmask = pmask(pp, ss, 0); d->wmask = qmask(pp, ss);
      break;
    case 0xA3: case 0xA4: /* BTST/BTSTS Ws,#bit4 */
      d->op = hi == 0xA3 ? OP_BTST_W : OP_BTSTS_W; d->sm = pp; d->sr = ss; d->k = (w >> 12) & 15;
      d->sub = (w >> 11) & 1; /* 1 = .Z */
      d->rmask = pmask(pp, ss, 0);
      if (hi == 0xA4) d->wmask = qmask(pp, ss);
      break;
    case 0xA5: d->op = OP_BTSTWB; d->sm = pp; d->sr = ss; d->wb = (w >> 11) & 15; d->sub = (w >> 15) & 1; d->rmask = pmask(pp, ss, 0); break;
    case 0xA6: case 0xA7: d->op = OP_BTSKIP_W; d->sub = hi == 0xA6; /* 1 = skip if set */ d->sm = pp; d->sr = ss; d->k = (w >> 12) & 15; d->rmask = pmask(pp, ss, 0); break;
    case 0xA8: case 0xA9: case 0xAA:
      d->op = OP_BIT_F; d->sub = (uint8_t)(hi - 0xA8); d->k = w & 0x1FFF; d->k2 = (w >> 13) & 7; break;
    case 0xAB: d->op = OP_BTST_F; d->k = w & 0x1FFF; d->k2 = (w >> 13) & 7; break;
    case 0xAC: d->op = OP_BTSTS_F; d->k = w & 0x1FFF; d->k2 = (w >> 13) & 7; break;
    case 0xAD: d->op = OP_BSW; d->sm = pp; d->sr = ss; d->wb = (w >> 11) & 15; d->sub = (w >> 15) & 1; d->rmask = pmask(pp, ss, 0); d->wmask = qmask(pp, ss); break;
    case 0xAE: case 0xAF: d->op = OP_BTSKIP_F; d->sub = hi == 0xAE; d->k = w & 0x1FFF; d->k2 = (w >> 13) & 7; break;
    case 0xB0: case 0xB1: case 0xB2: case 0xB3: {
      static const uint8_t m[8] = {AL_ADD, AL_ADDC, AL_SUB, AL_SUBB, AL_AND, AL_XOR, AL_IOR, 255};
      int s = (int)((hi - 0xB0) * 2 + ((w >> 15) & 1));
      d->dr = ss; d->b = B; d->wmask = 1u << ss;
      if (s == 7) {
        if ((w & 0xF000) == 0xC000) { d->op = OP_MOV_LITB; d->k = (w >> 4) & 0xFF; }
        else if ((w & 0xC000) == 0x8000) { d->op = OP_MOV_LIT; d->k = (w >> 4) & 0x3FF; }
        else d->op = OP_ILL;
        break;
      }
      d->op = OP_ALU_LW; d->sub = m[s]; d->k = B ? ((w >> 4) & 0xFF) : ((w >> 4) & 0x3FF);
      break;
    }
    case 0xB4: case 0xB5: case 0xB6: case 0xB7: case 0xBD: {
      static const uint8_t m[8] = {AL_ADD, AL_ADDC, AL_SUB, AL_SUBB, AL_AND, AL_XOR, AL_IOR, 255};
      int D = (w >> 13) & 1;
      d->b = B; d->k = w & 0x1FFF; d->x = (uint8_t)D;
      if (hi == 0xBD) { d->op = OP_ALU_F; d->sub = (w & 0x8000) ? AL_SUBBR : AL_SUBR; }
      else {
        int s = (int)((hi - 0xB4) * 2 + ((w >> 15) & 1));
        if (s == 7) { if (D) { d->op = OP_MOV_WREGF; } else d->op = OP_ILL; break; }
        d->op = OP_ALU_F; d->sub = m[s];
      }
      if (!D) d->wmask = 1;
      break;
    }
    case 0xB8: case 0xB9: {
      int u = (int)(((hi & 1) << 1) | ((w >> 15) & 1)); /* 0 UU, 1 US, 2 SU, 3 SS */
      d->wb = (w >> 11) & 15;
      int lit = (w & 0x60) == 0x60;
      if (ECORE && ((w >> 8) & 7) == 7 && has_dsp) { /* MUL to accumulator */
        d->op = OP_MULACC; d->sub = (uint8_t)u; d->x = (w >> 7) & 1;
        if (lit) { d->sm = 7; d->k = w & 0x1F; } else { d->sm = pp; d->sr = ss; d->rmask = pmask(pp, ss, 0); }
        break;
      }
      if (ECORE && (w & 0x80)) { /* MULW */
        d->op = OP_MULW; d->sub = (uint8_t)u; d->dr = ((w >> 8) & 7) * 2; d->wmask = 1u << d->dr;
      } else {
        if (w & 0x80) break;
        d->op = OP_MUL; d->sub = (uint8_t)u; d->dr = dd & 14; d->wmask = 3u << (dd & 14);
        if (dd & 1) { d->op = OP_ILL; break; }
      }
      if (lit) { if (u == 1 || u == 3) { d->op = OP_ILL; break; } d->sm = 7; d->k = w & 0x1F; }
      else { d->sm = pp; d->sr = ss; d->rmask = pmask(pp, ss, 0); }
      break;
    }
    case 0xBA: case 0xBB:
      d->op = hi == 0xBA ? OP_TBLRD : OP_TBLWT; d->sub = (w >> 15) & 1; /* 1 = high */
      d->b = B; d->sm = pp; d->sr = ss; d->dm = qq; d->dr = dd;
      if (pp >= 6 || qq >= 6) { d->op = OP_ILL; break; }
      d->cyc = (hi == 0xBA && ECORE) ? 5 : 2;
      d->rmask = pmask(pp, ss, 0);
      d->wmask = qmask(qq, dd);
      break;
    case 0xBC:
      if (w & 0x8000) break;
      d->op = OP_MUL_F; d->b = B; d->k = w & 0x1FFF; d->wmask = B ? 0x4 : 0xC;
      if (w & 0x2000) d->op = OP_ILL;
      break;
    case 0xBE:
      if ((w & 0xF880) == 0x0000) { /* MOV.D Ws, Wnd */
        d->op = OP_MOVD_S; d->sm = pp; d->sr = ss; d->dr = dd & 14; d->cyc = 2;
        /* MPLAB's simulator (E/C): a RAW stall on the MOV.D source pointer costs 2 cycles */
        if (ECORE && mdb_compat) d->keepwr = 2;
        if (pp >= 6) { d->op = OP_ILL; break; }
        d->rmask = pmask(pp, ss, 0); d->wmask = 3u << (dd & 14);
      } else if ((w & 0xC070) == 0x8000 || (w & 0xC071) == 0x8000) { /* MOV.D Wns, Wd */
        d->op = OP_MOVD_D; d->sr = ss & 14; d->dm = qq; d->dr = dd; d->cyc = 2;
        if (qq >= 6 || (ss & 1)) { d->op = OP_ILL; break; }
        d->wmask = qmask(qq, dd);
      }
      break;
    case 0xBF: {
      int D = (w >> 13) & 1;
      if (!(w & 0x8000)) break;
      d->op = OP_MOV_F; d->b = B; d->k = w & 0x1FFF; d->x = (uint8_t)D;
      if (!D) d->wmask = 1;
      break;
    }
    case 0xC0: case 0xC1: case 0xC2: case 0xC3: case 0xC4: case 0xC5: case 0xC6: case 0xC7:
    case 0xC8: case 0xC9: case 0xCA: case 0xCB: case 0xCC: case 0xCD: case 0xCE: case 0xCF:
      if (hi == 0xCF) {  /* FF1L / FF1R */
        if ((w & 0x7800) == 0) {
          d->op = (w & 0x8000) ? OP_FF1L : OP_FF1R; d->sm = pp; d->sr = ss; d->dr = dd;
          if (pp >= 6) { d->op = OP_ILL; break; }
          d->rmask = pmask(pp, ss, 0); d->wmask = 1u << dd;
        }
        break;
      }
      if (!has_dsp) break;
      /* DSP instructions: decoded in decode_dsp() */
      {
        extern void decode_dsp(ins_t *, uint32_t);
        decode_dsp(d, w);
      }
      break;
    case 0xD0: case 0xD1: case 0xD2: case 0xD3: {
      static const uint8_t m[8] = {UN_SL, 255, UN_LSR, UN_ASR, UN_RLNC, UN_RLC, UN_RRNC, UN_RRC};
      int s = (int)((hi - 0xD0) * 2 + ((w >> 15) & 1));
      if (m[s] == 255) break;
      d->op = OP_UN_W; d->sub = m[s]; d->b = B; d->sm = pp; d->sr = ss; d->dm = qq; d->dr = dd;
      if (pp >= 6 || qq >= 6) { d->op = OP_ILL; break; }
      d->rmask = pmask(pp, ss, 0); d->wmask = qmask(qq, dd);
      break;
    }
    case 0xD4: case 0xD5: case 0xD6: case 0xD7: {
      static const uint8_t m[8] = {UN_SL, 255, UN_LSR, UN_ASR, UN_RLNC, UN_RLC, UN_RRNC, UN_RRC};
      int s = (int)((hi - 0xD4) * 2 + ((w >> 15) & 1));
      if (m[s] == 255) break;
      d->op = OP_UN_F; d->sub = m[s]; d->b = B; d->k = w & 0x1FFF; d->x = (w >> 13) & 1;
      if (!d->x) d->wmask = 1;
      break;
    }
    case 0xD8: {
      int U = (w >> 15) & 1, Wd = (w >> 6) & 1;
      if (w & 0x20) { break; } /* DIV2 (dsPIC33C) not implemented */
      if (w & 0x10) break;
      d->op = OP_DIV; d->sub = (uint8_t)(U | (Wd << 1)); d->wb = (w >> 11) & 15; d->sr = (w >> 7) & 15; d->dr = ss;
      d->wmask = 3;
      if (ss < 2) d->op = OP_ILL;
      break;
    }
    case 0xD9:
      if (!has_dsp || (w & 0x80F0)) break;
      d->op = OP_DIVF; d->sr = (w >> 11) & 15; d->dr = ss; d->wmask = 3; break;
    case 0xDA: if ((w & 0xC000) == 0x4000) d->op = OP_BREAK; break;
    case 0xDD: case 0xDE: {
      int s = (hi == 0xDD) ? 0 : ((w & 0x8000) ? 2 : 1); /* SL, LSR, ASR */
      if (hi == 0xDD && (w & 0x8000)) break;
      if (w & 0x30) break;
      d->op = OP_SHIFTN; d->sub = (uint8_t)s; d->wb = (w >> 11) & 15; d->dr = dd;
      if (w & 0x40) { d->x = 1; d->k = w & 15; } else { d->sr = ss; }
      d->wmask = 1u << dd;
      /* MPLAB's simulator: barrel-shift instructions neither cause a RAW stall in the next
         instruction nor hide an older writer (the instruction before them) */
      if (mdb_compat) { d->wmask = 0; d->keepwr = 1; }
      break;
    }
    case 0xDF:
      if ((w & 0xF800) == 0) {
        d->op = OP_FBCL; d->sm = pp; d->sr = ss; d->dr = dd;
        if (pp >= 6) { d->op = OP_ILL; break; }
        d->rmask = pmask(pp, ss, 0); d->wmask = 1u << dd;
      }
      break;
    case 0xE0:
      if ((w & 0xFB80) == 0) { d->op = OP_CP0_W; d->b = (w >> 10) & 1; d->sm = pp; d->sr = ss; d->rmask = pmask(pp, ss, 0); if (pp >= 6) d->op = OP_ILL; }
      break;
    case 0xE1: {
      int cpb = (w >> 15) & 1;
      d->op = OP_CP_W; d->b = (w >> 10) & 1; d->wb = (w >> 11) & 15; d->sub = (uint8_t)cpb;
      if ((w & 0x60) == 0x60) {
        if (FCORE) { if (w & 0x0380) { d->op = OP_ILL; break; } d->k = w & 0x1F; }
        else d->k = (int32_t)((((w >> 7) & 7) << 5) | (w & 0x1F));
        d->sm = 7;
      } else {
        if (w & 0x0380) { d->op = OP_ILL; break; }
        d->sm = pp; d->sr = ss; d->rmask = pmask(pp, ss, 0);
      }
      break;
    }
    case 0xE2: case 0xE3: {
      if (hi == 0xE2) { if (w & 0xA000) break; d->op = OP_CP_F; d->sub = 2; }
      else { if (w & 0x2000) break; d->op = OP_CP_F; d->sub = (w >> 15) & 1; }
      d->b = B; d->k = w & 0x1FFF;
      break;
    }
    case 0xE6: case 0xE7: {
      /* E6: CPSGT (bit15=0) / CPSLT (bit15=1); E7: CPSNE (bit15=0) / CPSEQ (bit15=1) */
      static const uint8_t cond[4] = {0x0C /*GT*/, 0x05 /*LT*/, 0x0A /*NE*/, 0x02 /*EQ*/};
      int s = (int)((hi - 0xE6) * 2 + ((w >> 15) & 1));
      d->sub = cond[s]; d->b = (w >> 10) & 1; d->wb = (w >> 11) & 15; d->sr = ss;
      if (FCORE) {
        if (w & 0x03F0) break;
        d->op = OP_CPS;
      } else {
        int off = sext((w >> 4) & 0x3F, 6);
        if (w & 0x0200 && 0) break;
        if (off == 1) d->op = OP_CPS;
        else { d->op = OP_CPBR; d->k = (int32_t)((2 * i + 2 + 2 * off) & 0xFFFFFE); d->k2 = 4; }
      }
      break;
    }
    case 0xE8: case 0xE9: case 0xEA: case 0xEB: {
      static const uint8_t m[8] = {UN_INC, UN_INC2, UN_DEC, UN_DEC2, UN_NEG, UN_COM, 254, 253};
      int s = (int)((hi - 0xE8) * 2 + ((w >> 15) & 1));
      if (m[s] >= 253) { /* CLR / SETM Wd */
        if (w & 0x7F) break;
        d->op = OP_SET_W; d->sub = m[s] == 253; d->b = B; d->dm = qq; d->dr = dd;
        if (qq >= 6) { d->op = OP_ILL; break; }
        d->wmask = qmask(qq, dd);
        break;
      }
      d->op = OP_UN_W; d->sub = m[s]; d->b = B; d->sm = pp; d->sr = ss; d->dm = qq; d->dr = dd;
      if (pp >= 6 || qq >= 6) { d->op = OP_ILL; break; }
      d->rmask = pmask(pp, ss, 0); d->wmask = qmask(qq, dd);
      break;
    }
    case 0xEC: case 0xED: case 0xEE: case 0xEF: {
      static const uint8_t m[8] = {UN_INC, UN_INC2, UN_DEC, UN_DEC2, UN_NEG, UN_COM, 254, 253};
      int s = (int)((hi - 0xEC) * 2 + ((w >> 15) & 1));
      int D = (w >> 13) & 1;
      d->b = B; d->k = w & 0x1FFF; d->x = (uint8_t)D;
      if (m[s] >= 253) {
        if (!D) { if (w & 0x1FFF) break; d->op = OP_SET_WREG; d->sub = m[s] == 253; d->wmask = 1; }
        else { d->op = OP_SET_F; d->sub = m[s] == 253; }
        break;
      }
      d->op = OP_UN_F; d->sub = m[s];
      if (!D) d->wmask = 1;
      break;
    }
    case 0xF0: case 0xF1: case 0xF2: case 0xF3:
      if (!has_dsp) break;
      {
        extern void decode_dsp(ins_t *, uint32_t);
        decode_dsp(d, w);
      }
      break;
    case 0xF8: d->op = OP_PUSH_F; d->k = w & 0xFFFE; d->wmask = 1u << 15; if (w & 1) d->op = OP_ILL; break;
    case 0xF9: d->op = OP_POP_F; d->k = w & 0xFFFE; d->rmask = 1u << 15; if (w & 1) d->op = OP_ILL; break;
    case 0xFA:
      if ((w & 0xC000) == 0x0000) { d->op = OP_LNK; d->k = w & 0x3FFE; d->wmask = (1u << 14) | (1u << 15); }
      else if (w == 0xFA8000) { d->op = OP_ULNK; d->wmask = (1u << 14) | (1u << 15); d->rmask = 1u << 14; }
      break;
    case 0xFB:
      if (w & 0x7800) break;
      d->op = (w & 0x8000) ? OP_ZE : OP_SE; d->sm = pp; d->sr = ss; d->dr = dd;
      if (pp >= 6) { d->op = OP_ILL; break; }
      d->rmask = pmask(pp, ss, 0); d->wmask = 1u << dd;
      break;
    case 0xFC: if (!(w & 0xC000)) { d->op = OP_DISI; d->k = w & 0x3FFF; } break;
    case 0xFD:
      if ((w & 0xF870) == 0x0000) { d->op = OP_EXCH; d->sr = ss; d->dr = dd; d->wmask = (1u << ss) | (1u << dd); }
      else if ((w & 0xFFF0) == 0x4000) { d->op = OP_DAW; d->dr = ss; d->wmask = 1u << ss; }
      else if ((w & 0xBFF0) == 0x8000) { d->op = OP_SWAP; d->b = B; d->dr = ss; d->wmask = 1u << ss; }
      break;
    case 0xFE: {
      uint32_t lo = w & 0xFFFF;
      if (lo == 0x0000) d->op = OP_RESET;
      else if (lo == 0x4000 || lo == 0x4001) d->op = OP_PWRSAV;
      else if (lo == 0x6000) d->op = OP_CLRWDT;
      else if (lo == 0x8000) { d->op = OP_POPS; d->wmask = 0xF; }
      else if (lo == 0xA000) d->op = OP_PUSHS;
      else if (ECORE && (lo & 0xF000) == 0xC000) { d->op = OP_MOVPAG; d->sub = (lo >> 10) & 3; d->k = lo & 0x3FF; d->keepwr = mdb_compat; }
      else if (ECORE && (lo & 0xF3F0) == 0xD000) { d->op = OP_MOVPAG; d->sub = (lo >> 10) & 3; d->x = 1; d->sr = ss; d->keepwr = mdb_compat; }
      /* (MPLAB's simulator: MOVPAG is invisible to the RAW-stall logic, like the barrel shifts) */
      break;
    }
    case 0xFF: d->op = OP_NOP; break; /* NOPR */
    default: break;
  }
  if (d->op == OP_ILL) { d->wmask = 0; d->rmask = 0; }
  /* MOV-class instructions: 1 extra cycle for a PSV read ([Ws+Slit10] behaves like the others in
     MPLAB's simulator; MOV.D costs 2 on the E/C cores) */
  switch (d->op) {
    case OP_MOV_GH: case OP_MOV_FW: case OP_MOV_F: case OP_DSPMAC: case OP_DSPCLR: case OP_MOVSAC:
    case OP_ED: d->psv = 1; break;
    case OP_MOVD_S: d->psv = ECORE ? 2 : 1; break;
    /* MOV [Ws+Slit10]: datasheet 1 like the other MOVs; MPLAB's simulator charges 2 (word) or
       3 (byte) */
    case OP_MOV_LOS: d->psv = mdb_compat ? (d->b ? 3 : 2) : 1; break;
    default: break;
  }
}

/* ------------------------------------------------------------------------------------------ */
/* DSP                                                                                         */

#include "pic24sim_dsp.inc"

/* ------------------------------------------------------------------------------------------ */
/* interpreter                                                                                 */

static inline int cond_true(int c) {
  int C = sr & SR_C, Z = (sr & SR_Z) != 0, N = (sr & SR_N) != 0, OV = (sr & SR_OV) != 0;
  switch (c) {
    case 0x0: return OV;
    case 0x1: return C != 0;
    case 0x2: return Z;
    case 0x3: return N;
    case 0x4: return Z || (N != OV);       /* LE */
    case 0x5: return N != OV;              /* LT */
    case 0x6: return !C || Z;              /* LEU */
    case 0x7: return 1;
    case 0x8: return !OV;
    case 0x9: return !C;
    case 0xA: return !Z;
    case 0xB: return !N;
    case 0xC: return !Z && (N == OV);      /* GT */
    case 0xD: return N == OV;              /* GE */
    case 0xE: return C && !Z;              /* GTU */
    case 16: return (sr & SR_OA) != 0;
    case 17: return (sr & SR_OB) != 0;
    case 18: return (sr & SR_SA) != 0;
    case 19: return (sr & SR_SB) != 0;
    default: return 0;
  }
}

static uint32_t sp_low; /* lowest legal stack address (start of RAM) */
static inline void push16(uint16_t v) {
  uint32_t a = W[15];
  wr16(a, v);
  W[15] = (uint16_t)(a + 2);
  uint16_t lim = a_splim ? WR16(a_splim) : 0;
  if (UNLIKELY(lim && a >= lim)) stop_err("stack error trap (W15 > SPLIM)");
}
static inline uint16_t pop16(void) {
  uint16_t a = (uint16_t)(W[15] - 2);
  W[15] = a;
  if (UNLIKELY(a < sp_low)) stop_err("stack error trap (W15 below the start of RAM)");
  return rd16(a);
}
static inline void push_ret(uint32_t ret) {
  uint16_t lo = (uint16_t)(ret & 0xFFFE);
  if (ECORE && (corcon & CC_SFA)) lo |= 1;
  push16(lo);
  push16((uint16_t)((ret >> 16) & 0x7F));
  if (ECORE) { corcon &= ~CC_SFA; update_sfa(); }
}
static inline uint32_t pop_ret(void) {
  uint16_t hi = pop16(), lo = pop16();
  if (ECORE) { corcon = (uint16_t)((corcon & ~CC_SFA) | ((lo & 1) ? CC_SFA : 0)); update_sfa(); }
  return ((uint32_t)(hi & 0x7F) << 16) | (lo & 0xFFFE);
}

static inline int skip_words(uint32_t npc) {
  uint32_t j = npc >> 1;
  if (j >= pmwords) return 1;
  return insn_words(pm[j]);
}

static void do_divide(const ins_t *d) {
  int sgn = !(d->sub & 1), dbl = (d->sub >> 1) & 1;
  uint16_t divisor = W[d->dr];
  uint32_t dividend;
  if (dbl) dividend = ((uint32_t)W[d->wb] << 16) | W[d->sr];
  else dividend = sgn ? (uint32_t)(int32_t)(int16_t)W[d->sr] : W[d->sr];
  if (divisor == 0) { stop_err("math error trap (divide by zero)"); return; }
  uint16_t q, r; int ov = 0, cbit;
  if (sgn) {
    int32_t n = (int32_t)dividend, dv = (int16_t)divisor;
    int64_t qq = (int64_t)n / dv, rr = (int64_t)n % dv;
    if (qq > 32767 || qq < -32768) ov = 1;
    q = (uint16_t)qq; r = (uint16_t)rr;
    cbit = (int)((qq - (rr != 0 && ((n < 0) != (dv < 0)))) & 1);  /* LSB of floor(n/dv) */
  } else {
    uint32_t qq = dividend / divisor, rr = dividend % divisor;
    if (qq > 0xFFFF) ov = 1;
    q = (uint16_t)qq; r = (uint16_t)rr;
    cbit = (int)(qq & 1);
  }
  setw(0, q); setw(1, r);
  /* C is not documented for DIV; the iterative divider leaves the LSB of the floored quotient
     there (as MPLAB's simulator shows) */
  sr = (uint16_t)(sr & ~(SR_N | SR_OV | SR_Z | SR_C));
  if (cbit) sr |= SR_C;
  if (ov) sr |= SR_OV;
  if (sgn && (r & 0x8000)) sr |= SR_N;
  if (r == 0) sr |= SR_Z;
}

static void do_divf(const ins_t *d) {
  int16_t num = (int16_t)W[d->sr], dv = (int16_t)W[d->dr];
  if (dv == 0) { stop_err("math error trap (divide by zero)"); return; }
  int32_t n = (int32_t)num << 15;
  int32_t q = n / dv, r = n % dv;
  int ov = (q > 32767 || q < -32768);
  setw(0, (uint16_t)q); setw(1, (uint16_t)r);
  sr = (uint16_t)(sr & ~(SR_N | SR_OV | SR_Z | SR_C));
  if ((q - (r != 0 && ((n < 0) != (dv < 0)))) & 1) sr |= SR_C;
  if (ov) sr |= SR_OV;
  if ((uint16_t)r & 0x8000) sr |= SR_N;
  if (r == 0) sr |= SR_Z;
}

static void trace(const ins_t *d) {
  fprintf(stderr, "%10llu %06X %06X %-16s W0=%04X W1=%04X W2=%04X W3=%04X W4=%04X W14=%04X W15=%04X SR=%04X\n",
          (unsigned long long)cyc, cur_pc, pm_read(cur_pc), opnames[d->op == OP_BRK ? brk_orig[cur_pc >> 1] : d->op],
          W[0], W[1], W[2], W[3], W[4], W[14], W[15], sr);
}

static int markregs;
static uint32_t sp_at_check = 0xFFFFFFFF; /* W15 when the check symbol (default _main) is reached */
static int handle_brk(uint32_t a) {
  if (a == done_addr) return 1;
  if (a == check_addr) { checking = 1; if (sp_at_check == 0xFFFFFFFF) sp_at_check = W[15]; }
  for (int i = 0; i < nmark; i++)
    if (mark_addr[i] == a) {
      if (markregs) printf("@%s %llu W0=%04X W1=%04X W2=%04X W3=%04X\n", mark_name[i], (unsigned long long)cyc, W[0], W[1], W[2], W[3]);
      else printf("@%s %llu\n", mark_name[i], (unsigned long long)cyc);
    }
  return 0;
}

/* Execute one instruction (the one at pc). Returns 0 normally, 1 to stop (done). */
static __attribute__((always_inline)) inline int step(const int tracing) {
  const ins_t *d = &code[pc >> 1];
  unsigned op = d->op;
  if (tracing && icount < trace_n) trace(d);
  if (UNLIKELY(op == OP_BRK)) {
    if (handle_brk(pc)) return 1;
    op = brk_orig[pc >> 1];
  }
  icount++;
  /* RAW stall: the previous instruction wrote a W register that this one uses as a source
     pointer */
  if (UNLIKELY(d->rmask & lastwr)) cyc += 1u + (d->keepwr >> 1);
  if (LIKELY(!(d->keepwr & 1))) lastwr = (lastwr << 16) | d->wmask;
  cyc += d->cyc;
  uint32_t npc = pc + 2;
  switch (op) {
    case OP_NOP: case OP_CLRWDT: case OP_DISI: break;
    case OP_ILL: stop_err("illegal instruction"); return 0;
    case OP_UNPROG: stop_err("execution of unprogrammed flash"); return 0;
    case OP_BREAK: stop_err("BREAK instruction"); return 0;
    case OP_RESET: stop_err("RESET instruction"); return 0;
    case OP_PWRSAV: stop_err("PWRSAV instruction (sleep/idle)"); return 0;

    case OP_ALU_F: {
      uint32_t a = (uint32_t)d->k;
      if (d->b) {
        uint8_t f = rd8(a);
        uint16_t r = alu2(d->sub, f, W[0] & 0xFF, 1);
        if (d->x) wr8(a, (uint8_t)r); else setw(0, (uint16_t)((W[0] & 0xFF00) | (r & 0xFF)));
      } else {
        uint16_t f = rd16(a);
        uint16_t r = alu2(d->sub, f, W[0], 0);
        if (d->x) wr16(a, r); else setw(0, r);
      }
      break;
    }
    case OP_ALU_LW: {
      int r = d->dr;
      uint16_t v = alu2(d->sub, d->b ? (W[r] & 0xFF) : W[r], (uint32_t)d->k, d->b);
      if (d->b) setw(r, (uint16_t)((W[r] & 0xFF00) | (v & 0xFF))); else setw(r, v);
      break;
    }
    case OP_ALU_3: {
      uint32_t a = d->b ? (W[d->wb] & 0xFF) : W[d->wb];
      uint32_t s = (d->sm == 7) ? (uint32_t)d->k : get_src(d->sm, d->sr, 0, d->b);
      uint16_t v = alu2(d->sub, a, s, d->b);
      put_dst(d->dm, d->dr, 0, d->b, v);
      break;
    }
    case OP_UN_F: {
      uint32_t a = (uint32_t)d->k;
      if (d->b) {
        uint16_t r = alu1(d->sub, rd8(a), 1);
        if (d->x) wr8(a, (uint8_t)r); else setw(0, (uint16_t)((W[0] & 0xFF00) | (r & 0xFF)));
      } else {
        uint16_t r = alu1(d->sub, rd16(a), 0);
        if (d->x) wr16(a, r); else setw(0, r);
      }
      break;
    }
    case OP_UN_W: {
      uint16_t s = get_src(d->sm, d->sr, 0, d->b);
      put_dst(d->dm, d->dr, 0, d->b, alu1(d->sub, s, d->b));
      break;
    }
    case OP_SET_F: {
      uint16_t v = d->sub ? 0xFFFF : 0;
      if (d->b) wr8((uint32_t)d->k, (uint8_t)v); else wr16((uint32_t)d->k, v);
      break;
    }
    case OP_SET_WREG: {
      uint16_t v = d->sub ? 0xFFFF : 0;
      if (d->b) setw(0, (uint16_t)((W[0] & 0xFF00) | (v & 0xFF))); else setw(0, v);
      break;
    }
    case OP_SET_W: put_dst(d->dm, d->dr, 0, d->b, d->sub ? 0xFFFF : 0); break;

    case OP_MOV_GH: {
      uint16_t v;
      if (d->sm == 0) v = d->b ? (W[d->sr] & 0xFF) : W[d->sr];
      else {
        uint32_t a = ea_src(d->sm, d->sr, d->wb, d->b ? 1 : 2);
        v = d->b ? rd8(a) : rd16(a);
      }
      if (d->dm == 0) {
        if (d->b) W[d->dr] = (uint16_t)((W[d->dr] & 0xFF00) | (v & 0xFF)); else W[d->dr] = v;
        winit |= 1u << d->dr;
      } else {
        uint32_t a = ea_dst(d->dm, d->dr, d->wb, d->b ? 1 : 2);
        if (d->b) wr8(a, (uint8_t)v); else wr16(a, v);
      }
      break;
    }
    case OP_MOV_FW:
      /* MPLAB's simulator charges the E/C non-CPU-SFR read cycle only for this form */
      setw(d->dr, rd16((uint32_t)d->k));  /* (a timer read samples before the extra cycle) */
      if (UNLIKELY(mdb_compat) && (attr[d->k] & A_SFRX)) cyc++;
      break;
    case OP_MOV_WF: wr16((uint32_t)d->k, W[d->sr]); break;
    case OP_MOV_LOS: {
      chk_ptr(d->sr);
      uint32_t a = (uint16_t)(W[d->sr] + d->k) | unpaged[d->sr];
      if (d->b) { uint8_t v = rd8(a); setw(d->dr, (uint16_t)((W[d->dr] & 0xFF00) | v)); }
      else setw(d->dr, rd16(a));
      break;
    }
    case OP_MOV_LOD: {
      chk_ptr(d->dr);
      uint32_t a = (uint16_t)(W[d->dr] + d->k) | unpaged[d->dr];
      if (d->b) wr8(a, (uint8_t)W[d->sr]); else wr16(a, W[d->sr]);
      if (UNLIKELY(mdb_compat && eds && (a & 0x18000) == 0x8000)) eds_lodw_icount = icount;
      break;
    }
    case OP_MOV_LIT: setw(d->dr, (uint16_t)d->k); break;
    case OP_MOV_LITB: setw(d->dr, (uint16_t)((W[d->dr] & 0xFF00) | (d->k & 0xFF))); break;
    case OP_MOV_F: {
      uint32_t a = (uint32_t)d->k;
      if (d->b) {
        uint8_t v = rd8(a); flags_nz(v, 1);
        if (d->x) wr8(a, v); else setw(0, (uint16_t)((W[0] & 0xFF00) | v));
      } else {
        uint16_t v = rd16(a); flags_nz(v, 0);
        if (d->x) wr16(a, v); else setw(0, v);
      }
      break;
    }
    case OP_MOV_WREGF:
      if (d->b) wr8((uint32_t)d->k, (uint8_t)W[0]); else wr16((uint32_t)d->k, W[0]);
      break;
    case OP_MOVD_S: {
      uint16_t lo, hi;
      if (d->sm == 0) { lo = W[d->sr]; hi = W[(d->sr | 1)]; }
      else {
        uint32_t a;
        chk_ptr(d->sr);
        switch (d->sm) {
          case 1: a = W[d->sr]; break;
          case 2: a = W[d->sr]; modify(d->sr, -4, 0); break;
          case 3: a = W[d->sr]; modify(d->sr, 4, 0); break;
          case 4: modify(d->sr, -4, 0); a = W[d->sr]; break;
          default: modify(d->sr, 4, 0); a = W[d->sr]; break;
        }
        a |= unpaged[d->sr];
        lo = rd16(a); hi = rd16((a & 0x10000) | (uint16_t)(a + 2));
      }
      setw(d->dr, lo); setw(d->dr + 1, hi);
      break;
    }
    case OP_MOVD_D: {
      uint16_t lo = W[d->sr], hi = W[d->sr + 1];
      if (d->dm == 0) { setw(d->dr & 14, lo); setw((d->dr & 14) + 1, hi); break; }
      uint32_t a;
      chk_ptr(d->dr);
      switch (d->dm) {
        case 1: a = W[d->dr]; break;
        case 2: a = W[d->dr]; modify(d->dr, -4, 1); break;
        case 3: a = W[d->dr]; modify(d->dr, 4, 1); break;
        case 4: modify(d->dr, -4, 1); a = W[d->dr]; break;
        default: modify(d->dr, 4, 1); a = W[d->dr]; break;
      }
      a |= unpaged[d->dr];
      wr16(a, lo); wr16((a & 0x10000) | (uint16_t)(a + 2), hi);
      if (d->dr == 15 && (d->dm == 3 || d->dm == 5)) {
        uint16_t lim = a_splim ? WR16(a_splim) : 0;
        if (lim && W[15] > lim + 2) stop_err("stack error trap (W15 > SPLIM)");
      }
      break;
    }
    case OP_SWAP: {
      uint16_t v = W[d->dr];
      if (d->b) v = (uint16_t)((v & 0xFF00) | ((v & 0x0F) << 4) | ((v >> 4) & 0x0F));
      else v = (uint16_t)((v << 8) | (v >> 8));
      setw(d->dr, v);
      break;
    }
    case OP_EXCH: { uint16_t t = W[d->sr]; setw(d->sr, W[d->dr]); setw(d->dr, t); break; }
    case OP_DAW: {
      uint32_t v = W[d->dr] & 0xFF; int c = sr & SR_C;
      if ((v & 0x0F) > 9 || (sr & SR_DC)) v += 6;
      if (v > 0xFF) c = 1;
      if (((v >> 4) & 0x0F) > 9 || c) { v += 0x60; }
      if (v > 0xFF) c = 1;
      setw(d->dr, (uint16_t)((W[d->dr] & 0xFF00) | (v & 0xFF)));
      sr = (uint16_t)((sr & ~SR_C) | (c ? SR_C : 0));
      break;
    }
    case OP_SE: {
      uint16_t v = (uint16_t)(int16_t)(int8_t)get_src(d->sm, d->sr, 0, 1);
      setw(d->dr, v);
      flags_nz(v, 0);
      sr = (uint16_t)((sr & ~SR_C) | ((v & 0x8000) ? 0 : SR_C));
      break;
    }
    case OP_ZE: {
      uint16_t v = get_src(d->sm, d->sr, 0, 1) & 0xFF;
      setw(d->dr, v);
      flags_nz(v, 0);
      sr |= SR_C;
      break;
    }
    case OP_FF1L: case OP_FF1R: {
      uint16_t v = get_src(d->sm, d->sr, 0, 0), r = 0;
      if (v) {
        if (op == OP_FF1L) { r = 1; while (!(v & 0x8000)) { v <<= 1; r++; } }
        else { r = 1; while (!(v & 1)) { v >>= 1; r++; } }
      }
      setw(d->dr, r);
      sr = (uint16_t)((sr & ~SR_C) | (r ? 0 : SR_C));
      break;
    }
    case OP_FBCL: {
      uint16_t v = get_src(d->sm, d->sr, 0, 0);
      uint16_t sign = v & 0x8000, t = (uint16_t)(v << 1);
      int sh = 0;
      while (sh < 15 && (t & 0x8000) == sign) { t = (uint16_t)(t << 1); sh++; }
      setw(d->dr, (uint16_t)(-sh));
      sr = (uint16_t)((sr & ~SR_C) | (sh == 15 ? SR_C : 0));
      break;
    }

    case OP_BIT_W: {
      uint16_t m = (uint16_t)(1u << d->k);
      if (d->sm == 0) {
        uint16_t v = W[d->sr];
        v = d->sub == 0 ? (v | m) : d->sub == 1 ? (uint16_t)(v & ~m) : (uint16_t)(v ^ m);
        setw(d->sr, v);
      } else {
        uint32_t a = ea_src(d->sm, d->sr, 0, d->b ? 1 : 2);
        if (d->b) {
          uint8_t v = rd8(a);
          v = d->sub == 0 ? (uint8_t)(v | m) : d->sub == 1 ? (uint8_t)(v & ~m) : (uint8_t)(v ^ m);
          wr8(a, v);
        } else {
          uint16_t v = rd16(a);
          v = d->sub == 0 ? (v | m) : d->sub == 1 ? (uint16_t)(v & ~m) : (uint16_t)(v ^ m);
          wr16(a, v);
        }
      }
      break;
    }
    case OP_BIT_F: {
      uint32_t a = (uint32_t)d->k; uint8_t m = (uint8_t)(1u << d->k2);
      uint8_t v = rd8(a);
      v = d->sub == 0 ? (uint8_t)(v | m) : d->sub == 1 ? (uint8_t)(v & ~m) : (uint8_t)(v ^ m);
      wr8(a, v);
      break;
    }
    case OP_BTST_W: case OP_BTSTS_W: {
      uint16_t m = (uint16_t)(1u << d->k);
      uint16_t v; uint32_t a = 0;
      if (d->sm == 0) v = W[d->sr]; else { a = ea_src(d->sm, d->sr, 0, 2); v = rd16(a); }
      int bit = (v & m) != 0;
      if (d->sub) sr = (uint16_t)((sr & ~SR_Z) | (bit ? 0 : SR_Z));
      else sr = (uint16_t)((sr & ~SR_C) | (bit ? SR_C : 0));
      if (op == OP_BTSTS_W) { if (d->sm == 0) setw(d->sr, v | m); else wr16(a, v | m); }
      break;
    }
    case OP_BTST_F: case OP_BTSTS_F: {
      uint32_t a = (uint32_t)d->k; uint8_t m = (uint8_t)(1u << d->k2);
      uint8_t v = rd8(a);
      sr = (uint16_t)((sr & ~SR_Z) | ((v & m) ? 0 : SR_Z));
      if (op == OP_BTSTS_F) wr8(a, v | m);
      break;
    }
    case OP_BTSTWB: {
      uint16_t v = get_src(d->sm, d->sr, 0, 0);
      int bit = (v >> (W[d->wb] & 15)) & 1;
      if (d->sub) sr = (uint16_t)((sr & ~SR_Z) | (bit ? 0 : SR_Z));
      else sr = (uint16_t)((sr & ~SR_C) | (bit ? SR_C : 0));
      break;
    }
    case OP_BSW: {
      uint16_t m = (uint16_t)(1u << (W[d->wb] & 15));
      int bit = d->sub ? ((sr & SR_Z) == 0) : ((sr & SR_C) != 0);   /* BSW.Z writes !Z */
      if (d->sm == 0) { uint16_t v = W[d->sr]; setw(d->sr, bit ? (v | m) : (uint16_t)(v & ~m)); }
      else {
        uint32_t a = ea_src(d->sm, d->sr, 0, 2);
        uint16_t v = rd16(a);
        wr16(a, bit ? (v | m) : (uint16_t)(v & ~m));
      }
      break;
    }
    case OP_BTSKIP_W: {
      uint16_t v = get_src(d->sm, d->sr, 0, 0);
      int bit = (v >> d->k) & 1;
      if (bit == d->sub) {
        int n = skip_words(npc); npc += 2 * n; cyc += n;
        /* MPLAB's simulator (E/C cores): a taken BTSC skip is 1 cycle shorter (BTSS f: 1 longer,
           see OP_BTSKIP_F) */
        if (UNLIKELY(mdb_ec) && !d->sub) cyc--;
      }
      break;
    }
    case OP_BTSKIP_F: {
      int bit = (rd8((uint32_t)d->k) >> d->k2) & 1;
      if (bit == d->sub) {
        int n = skip_words(npc); npc += 2 * n; cyc += n;
        if (UNLIKELY(mdb_ec)) cyc += d->sub ? 1 : -1;
      }
      break;
    }
    case OP_SHIFTN: {
      uint16_t v = W[d->wb];
      /* shift by Wns: counts above 15 shift everything out (ASR: sign fill); ASR only looks at
         Wns<4:0>, SL/LSR at the whole register (as in MPLAB's simulator) */
      unsigned n = d->x ? (unsigned)d->k : W[d->sr];
      if (d->sub == 2) n &= 0x1F;
      uint16_t r;
      if (n > 15) r = (d->sub == 2 && (v & 0x8000)) ? 0xFFFF : 0;
      else if (d->sub == 0) r = (uint16_t)(v << n);
      else if (d->sub == 1) r = (uint16_t)(v >> n);
      else r = (uint16_t)((int16_t)v >> n);
      setw(d->dr, r);
      flags_nz(r, 0);
      break;
    }

    case OP_CP_F: {
      uint32_t a = (uint32_t)d->k;
      if (d->b) {
        uint8_t f = rd8(a);
        if (d->sub == 2) ALU_SUB(f, 0, 1, 1, 0);
        else if (d->sub == 1) ALU_SUB(f, W[0] & 0xFF, sr & SR_C, 1, 1);
        else ALU_SUB(f, W[0] & 0xFF, 1, 1, 0);
      } else {
        uint16_t f = rd16(a);
        if (d->sub == 2) ALU_SUB(f, 0, 1, 0, 0);
        else if (d->sub == 1) ALU_SUB(f, W[0], sr & SR_C, 0, 1);
        else ALU_SUB(f, W[0], 1, 0, 0);
      }
      break;
    }
    case OP_CP_W: {
      uint32_t a = d->b ? (W[d->wb] & 0xFF) : W[d->wb];
      uint32_t s = (d->sm == 7) ? (uint32_t)d->k : get_src(d->sm, d->sr, 0, d->b);
      if (d->sub) ALU_SUB(a, s, sr & SR_C, d->b, 1); else ALU_SUB(a, s, 1, d->b, 0);
      break;
    }
    case OP_CP0_W: { uint32_t s = get_src(d->sm, d->sr, 0, d->b); ALU_SUB(s, 0, 1, d->b, 0); break; }
    case OP_CPS: case OP_CPBR: {
      uint16_t a = W[d->wb], b = W[d->sr];
      int t;
      if (d->b) { a &= 0xFF; b &= 0xFF; }
      switch (d->sub) {
        case 0x0C: t = d->b ? ((int8_t)a > (int8_t)b) : ((int16_t)a > (int16_t)b); break;
        case 0x05: t = d->b ? ((int8_t)a < (int8_t)b) : ((int16_t)a < (int16_t)b); break;
        case 0x0A: t = a != b; break;
        default: t = a == b; break;
      }
      if (t) {
        if (op == OP_CPS) { int n = skip_words(npc); npc += 2 * n; cyc += n; }
        else { npc = (uint32_t)d->k; cyc += (uint32_t)d->k2; }
      }
      break;
    }

    case OP_MUL: {
      uint32_t a = W[d->wb];
      uint32_t s = (d->sm == 7) ? (uint32_t)d->k : get_src(d->sm, d->sr, 0, 0);
      uint32_t r;
      switch (d->sub) {
        case 0: r = a * s; break;
        case 1: r = (uint32_t)((int32_t)a * (int32_t)(int16_t)s); break;
        case 2: r = (uint32_t)((int32_t)(int16_t)a * (int32_t)s); break;
        default: r = (uint32_t)((int32_t)(int16_t)a * (int32_t)(int16_t)s); break;
      }
      setw(d->dr, (uint16_t)r); setw(d->dr + 1, (uint16_t)(r >> 16));
      break;
    }
    case OP_MULW: {
      uint32_t a = W[d->wb];
      uint32_t s = (d->sm == 7) ? (uint32_t)d->k : get_src(d->sm, d->sr, 0, 0);
      uint32_t r;
      switch (d->sub) {
        case 0: r = a * s; break;
        case 1: r = (uint32_t)((int32_t)a * (int32_t)(int16_t)s); break;
        case 2: r = (uint32_t)((int32_t)(int16_t)a * (int32_t)s); break;
        default: r = (uint32_t)((int32_t)(int16_t)a * (int32_t)(int16_t)s); break;
      }
      setw(d->dr, (uint16_t)r);
      break;
    }
    case OP_MUL_F: {
      uint32_t r;
      if (d->b) r = (uint32_t)rd8((uint32_t)d->k) * (W[0] & 0xFF);
      else r = (uint32_t)rd16((uint32_t)d->k) * W[0];
      setw(2, (uint16_t)r);
      if (!d->b) setw(3, (uint16_t)(r >> 16));   /* MUL.B f writes W2 only */
      break;
    }
    case OP_DIV: if (rep_first) do_divide(d); break;
    case OP_DIVF: if (rep_first) do_divf(d); break;

    case OP_BRA: npc = (uint32_t)d->k; break;
    case OP_BCC: if (cond_true(d->sub)) { npc = (uint32_t)d->k; cyc += (uint32_t)d->k2; } break;
    case OP_BRA_W: npc = (pc + 2 + 2 * (uint32_t)(int32_t)(int16_t)W[d->sr]) & 0xFFFFFE; break;
    case OP_GOTO: npc = (uint32_t)d->k; break;
    case OP_GOTO_W: npc = W[d->sr] & 0xFFFE; break;
    case OP_GOTO_L: npc = ((uint32_t)(W[d->wb] & 0x7F) << 16) | (W[d->sr] & 0xFFFE); break;
    case OP_CALL: push_ret(pc + 4); npc = (uint32_t)d->k; break;
    case OP_CALL_W: push_ret(pc + 2); npc = W[d->sr] & 0xFFFE; break;
    case OP_CALL_L: push_ret(pc + 2); npc = ((uint32_t)(W[d->wb] & 0x7F) << 16) | (W[d->sr] & 0xFFFE); break;
    case OP_RCALL: push_ret(pc + 2); npc = (uint32_t)d->k; break;
    case OP_RCALL_W: push_ret(pc + 2); npc = (pc + 2 + 2 * (uint32_t)(int32_t)(int16_t)W[d->sr]) & 0xFFFFFE; break;
    case OP_RETURN: npc = pop_ret(); break;
    case OP_RETFIE: {
      npc = pop_ret();
      /* the stacked SR<7:0> / IPL3 are in the high word in a real interrupt frame; no
         interrupts are simulated, so RETFIE behaves like RETURN */
      break;
    }
    case OP_RETLW: {
      npc = pop_ret();
      if (d->b) setw(d->dr, (uint16_t)((W[d->dr] & 0xFF00) | (d->k & 0xFF))); else setw(d->dr, (uint16_t)d->k);
      break;
    }
    case OP_REPEAT: {
      uint32_t n = d->sub ? (W[d->sr] & (FCORE ? 0x3FFF : 0xFFFF)) : (uint32_t)d->k;
      if (a_rcount) WR16(a_rcount) = (uint16_t)n;
      if (n) { rep_left = n + 1; sr |= SR_RA; loop_active = 1; }
      break;
    }
    case OP_DO: {
      uint32_t n = d->sub ? (W[d->sr] & (FCORE ? 0x3FFF : 0xFFFF)) : (uint32_t)d->k;
      int maxlev = FCORE ? 2 : 4;
      if (dolev >= maxlev) { stop_err("DO loop nesting too deep"); return 0; }
      dostk[dolev].start = pc + 4; dostk[dolev].end = (uint32_t)d->k2; dostk[dolev].count = (uint16_t)n;
      dolev++; loop_active = 1;
      sr |= SR_DA;
      corcon = (uint16_t)((corcon & ~0x0700) | (dolev << 8));
      npc = pc + 4;
      break;
    }
    case OP_PUSH_F: push16(rd16((uint32_t)d->k)); break;
    case OP_POP_F: { uint16_t v = pop16(); wr16((uint32_t)d->k, v); break; }
    case OP_LNK:
      push16(W[14]);
      setw(14, W[15]);
      W[15] = (uint16_t)(W[15] + d->k);
      if (ECORE) { corcon |= CC_SFA; update_sfa(); }
      break;
    case OP_ULNK:
      W[15] = W[14];
      setw(14, pop16());
      if (ECORE) { corcon &= ~CC_SFA; update_sfa(); }
      break;
    case OP_PUSHS: for (int r = 0; r < 4; r++) sh_w[r] = W[r]; sh_sr = sr; break;
    case OP_POPS:
      for (int r = 0; r < 4; r++) setw(r, sh_w[r]);
      sr = (uint16_t)((sr & ~(SR_C | SR_Z | SR_OV | SR_N | SR_DC)) | (sh_sr & (SR_C | SR_Z | SR_OV | SR_N | SR_DC)));
      break;
    case OP_TBLRD: {
      uint32_t a;
      chk_ptr(d->sr);
      switch (d->sm) {
        case 0: a = W[d->sr]; break; /* register direct source is not valid; treat as [Ws] */
        case 1: a = W[d->sr]; break;
        case 2: a = W[d->sr]; W[d->sr] = (uint16_t)(W[d->sr] - (d->b ? 1 : 2)); break;
        case 3: a = W[d->sr]; W[d->sr] = (uint16_t)(W[d->sr] + (d->b ? 1 : 2)); break;
        case 4: W[d->sr] = (uint16_t)(W[d->sr] - (d->b ? 1 : 2)); a = W[d->sr]; break;
        default: W[d->sr] = (uint16_t)(W[d->sr] + (d->b ? 1 : 2)); a = W[d->sr]; break;
      }
      uint32_t p = ((uint32_t)(WR16(a_tblpag) & 0xFF) << 16) | (a & 0xFFFE);
      uint32_t wv = pm_read(p);
      uint16_t v;
      if (d->sub) v = d->b ? ((a & 1) ? 0 : (uint16_t)((wv >> 16) & 0xFF)) : (uint16_t)((wv >> 16) & 0xFF);
      else v = d->b ? (uint16_t)((wv >> ((a & 1) * 8)) & 0xFF) : (uint16_t)(wv & 0xFFFF);
      put_dst(d->dm, d->dr, 0, d->b, v);
      break;
    }
    case OP_TBLWT: {
      uint16_t v = get_src(d->sm, d->sr, 0, d->b);
      (void)v;
      if (d->dm) (void)ea_dst(d->dm, d->dr, 0, d->b ? 1 : 2);
      if (ntblwt++ < MAXWARN) fprintf(stderr, "TBLWT pc=%06X ignored\n", cur_pc);
      break;
    }
    case OP_MOVPAG: {
      uint16_t v = d->x ? W[d->sr] : (uint16_t)d->k;
      if (d->sub == 0 && a_dsrpag) {
        if (v & 0x3FF) WR16(a_dsrpag) = v & 0x3FF;
      }
      else if (d->sub == 1 && a_dswpag) { if (v & 0x1FF) WR16(a_dswpag) = v & 0x1FF; }
      else if (d->sub == 2 && a_tblpag) WR16(a_tblpag) = v & 0xFF;
      else { stop_err("illegal MOVPAG"); return 0; }
      break;
    }
    case OP_BFEXT: case OP_BFINS: {
      int lsb = d->k2 & 15, msb = d->k2 >> 4;
      uint16_t m = (uint16_t)(((1u << (msb - lsb + 1)) - 1) << lsb);
      uint32_t a = 0; uint16_t v;
      if (d->x == 1) { a = (uint32_t)d->k; v = rd16(a); }
      else if (d->sm == 0) v = W[d->sr];
      else { a = ea_src(d->sm, d->sr, 0, 2); v = rd16(a); }
      if (op == OP_BFEXT) { setw(d->wb, (uint16_t)((v & m) >> lsb)); npc = pc + 4; break; }
      uint16_t ins = d->x == 2 ? (uint16_t)d->k : W[d->wb];
      v = (uint16_t)((v & ~m) | ((ins << lsb) & m));
      if (d->x == 1 || d->sm != 0) wr16(a, v); else setw(d->sr, v);
      npc = pc + 4;
      break;
    }
    DSP_CASES
    default: stop_err("internal error: bad opcode"); return 0;
  }
  /* After a taken branch, call or return the pipeline is refilled, so the next instruction is
     never stalled (as in MPLAB's simulator) */
  if (UNLIKELY(npc != pc + 2) && ((op >= OP_BRA && op <= OP_RETFIE) || op == OP_CPBR)) lastwr &= 0xFFFF0000u;
  pc = npc;
  return 0;
}

/* Slow-path wrapper handling REPEAT and DO loops around step(). */
static __attribute__((always_inline)) inline int step_loops(const int tracing) {
  if (LIKELY(!loop_active)) return step(tracing);
  loop_active = rep_left || dolev;  /* (cleared lazily) */
  if (!loop_active) return step(tracing);
  if (rep_left) {
    /* the target instruction is executed rep_left times */
    uint32_t tpc = pc;
    rep_multi = rep_left > 1;
    int iter = 0;
    while (rep_left) {
      rep_first = iter++ == 0;
      rep_last = rep_left == 1;
      if (rep_left == 1) sr &= ~SR_RA;
      pc = tpc;
      if (step(tracing)) return 1;
      if (err) return 0;
      rep_left--;
      if (a_rcount && rep_left) WR16(a_rcount) = (uint16_t)(rep_left - 1);
      if (cyc >= cyc_limit) return 0;
    }
    rep_first = 1; rep_multi = 0; rep_last = 0;
    /* a repeated instruction at the end of a DO loop */
    if (dolev && tpc == dostk[dolev - 1].end) goto doend;
    return 0;
  }
  {
    uint32_t this_pc = pc;
    rep_first = 1;
    if (step(tracing)) return 1;
    if (!dolev || this_pc != dostk[dolev - 1].end || rep_left) return 0;
  }
doend:
  {
    dolevel_t *l = &dostk[dolev - 1];
    if (l->count) { l->count--; pc = l->start; }
    else {
      dolev--;
      corcon = (uint16_t)((corcon & ~0x0700) | (dolev << 8));
      if (!dolev) sr &= ~SR_DA;
    }
  }
  return 0;
}

static void run_loop(const int tracing) {
  for (;;) {
    if (UNLIKELY(cyc >= cyc_limit)) return;
    if (step_loops(tracing)) return;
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

static void pm_set(uint32_t pcaddr, uint32_t val) {
  pcaddr &= 0xFFFFFE;
  if ((pcaddr >> 1) < pmwords) { pm[pcaddr >> 1] = val & 0xFFFFFF; pmset[pcaddr >> 1] = 1; return; }
  for (int i = 0; i < nxw; i++) if (xw[i].pcaddr == pcaddr) { xw[i].val = val & 0xFFFFFF; return; }
  xw = realloc(xw, (nxw + 1) * sizeof *xw);
  xw[nxw].pcaddr = pcaddr; xw[nxw].val = val & 0xFFFFFF; nxw++;
}

static int load_hex(const char *fn) {
  FILE *f = fopen(fn, "r");
  if (!f) { perror(fn); return 0; }
  char line[1100]; uint32_t base = 0;
  /* bytes at byte address = 2 * PC; 4 bytes per instruction word (the 4th is the phantom byte) */
  while (fgets(line, sizeof line, f)) {
    if (line[0] != ':') continue;
    unsigned n, a, t;
    if (sscanf(line + 1, "%2x%4x%2x", &n, &a, &t) != 3) continue;
    uint8_t b[256];
    for (unsigned i = 0; i < n; i++) { unsigned x; sscanf(line + 9 + 2 * i, "%2x", &x); b[i] = (uint8_t)x; }
    if (t == 0) {
      for (unsigned i = 0; i < n; i++) {
        uint32_t ba = base + a + i;
        uint32_t pcaddr = (ba >> 2) << 1; int byte = ba & 3;
        if (byte == 3) continue;
        uint32_t old = ((pcaddr >> 1) < pmwords && pmset[pcaddr >> 1]) ? pm[pcaddr >> 1] : 0;
        if ((pcaddr >> 1) >= pmwords) {
          old = 0;
          for (int k = 0; k < nxw; k++) if (xw[k].pcaddr == pcaddr) old = xw[k].val;
        }
        old = (old & ~(0xFFu << (8 * byte))) | ((uint32_t)b[i] << (8 * byte));
        pm_set(pcaddr, old);
      }
    } else if (t == 1) break;
    else if (t == 2) base = (uint32_t)((b[0] << 8) | b[1]) << 4;
    else if (t == 4) base = (uint32_t)((b[0] << 8) | b[1]) << 16;
  }
  fclose(f);
  return 1;
}

/* Minimal ELF32 reader: PT_LOAD segments for program memory (non-writable segments, PhysAddr in
   PC units, 2 file bytes per PC unit: 3 instruction bytes + 1 phantom byte per word) and the
   symbol table. */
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
  uint32_t phoff = U32(buf + 28), shoff = U32(buf + 32);
  uint32_t phentsize = U16(buf + 42), phnum = U16(buf + 44), shentsize = U16(buf + 46), shnum = U16(buf + 48);
  if (want_prog) {
    /* Program memory sections are PROGBITS with a processor-specific flag (XC16 marks data-space
       sections with an OS-specific flag instead).  Their load (PC) address comes from the
       segment containing them: PC = p_paddr + (sh_offset - p_offset) / 2. */
    for (uint32_t i = 0; i < shnum; i++) {
      uint8_t *sh = buf + shoff + i * shentsize;
      uint32_t type = U32(sh + 4), flags = U32(sh + 8), off = U32(sh + 16), size = U32(sh + 20);
      if (type != 1 || !size || !(flags & 0xF0000000u) || !(flags & 2)) continue;
      uint32_t pcbase = 0xFFFFFFFF;
      for (uint32_t j = 0; j < phnum; j++) {
        uint8_t *ph = buf + phoff + j * phentsize;
        uint32_t ptype = U32(ph), poff = U32(ph + 4), paddr = U32(ph + 12), filesz = U32(ph + 16);
        if (ptype == 1 && off >= poff && off + size <= poff + filesz) { pcbase = paddr + (off - poff) / 2; break; }
      }
      if (pcbase == 0xFFFFFFFF) { fprintf(stderr, "%s: section at offset 0x%x not in a segment\n", fn, off); continue; }
      for (uint32_t k = 0; k < size; k += 4) {
        uint32_t v = buf[off + k] | (k + 1 < size ? (uint32_t)buf[off + k + 1] << 8 : 0) |
                     (k + 2 < size ? (uint32_t)buf[off + k + 2] << 16 : 0);
        pm_set(pcbase + k / 2, v);
      }
    }
  }
  for (uint32_t i = 0; i < shnum; i++) {
    uint8_t *sh = buf + shoff + i * shentsize;
    uint32_t type = U32(sh + 4);
    if (type != 2) continue; /* SHT_SYMTAB */
    uint32_t off = U32(sh + 16), size = U32(sh + 20), link = U32(sh + 24), entsize = U32(sh + 36);
    uint8_t *strsh = buf + shoff + link * shentsize;
    uint32_t stroff = U32(strsh + 16);
    for (uint32_t k = 0; k + entsize <= size; k += entsize) {
      uint8_t *s = buf + off + k;
      uint32_t name = U32(s), value = U32(s + 4), shndx = U16(s + 14);
      uint8_t info = s[12];
      if (!name || shndx == 0) continue;
      const char *nm = (const char *)buf + stroff + name;
      int is_code = 0;
      if (shndx < shnum) {
        uint8_t *tsh = buf + shoff + shndx * shentsize;
        uint32_t shflags = U32(tsh + 8);
        is_code = (shflags & 4) != 0; /* SHF_EXECINSTR */
      }
      (void)info;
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

#include "pic24sim_device.inc"

static void usage(void) {
  fprintf(stderr, "usage: pic24sim [-d DEVICE] [--mark SYM]... [--done SYM] [--check-from SYM] [--stack]\n"
                  "                [--print SYM[:N]]... [--dump SYM|ADDR:N]... [--mdb-compat]\n"
                  "                [-l CYCLES] [-s] [-t N] prog.elf|prog.hex\n");
  exit(1);
}

static int stackrep;
int main(int argc, char **argv) {
  const char *dname = "PIC24FJ1024GB610", *fn = NULL, *donesym = "_done", *checksym = "_main";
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
    else if (!strcmp(a, "--mdb-compat")) { mdb_compat = 1; dc_word_hb = 0x10; }
    else if (!strcmp(a, "--mark-regs")) markregs = 1;
    else if (!strcmp(a, "-l") && i + 1 < argc) cyc_limit = (uint64_t)strtod(argv[++i], NULL);
    else if (!strcmp(a, "-t") && i + 1 < argc) trace_n = strtoull(argv[++i], NULL, 0);
    else if (!strcmp(a, "-s")) stats = 1;
    else if (a[0] == '-') usage();
    else fn = a;
  }
  if (!fn) usage();
  if (!setup_device(dname)) { fprintf(stderr, "unknown device %s\n", dname); return 1; }
  mdb_ec = mdb_compat && core != CORE_CLASSIC;

  /* input: prog.elf (program + symbols) or prog.hex (+ prog.elf for symbols if present) */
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
  } else {
    snprintf(f2, sizeof f2, "%s.elf", base);
    if (!load_elf(f2, 1)) return 1;
  }

  code = calloc(pmwords + 2, sizeof *code);
  brk_orig = calloc(pmwords + 2, 1);
  for (uint32_t i = 0; i < pmwords; i++) decode(i);
  code[pmwords].op = OP_UNPROG; code[pmwords + 1].op = OP_UNPROG;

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
    uint32_t wi = bks[i] >> 1;
    if (wi >= pmwords) continue;
    if (code[wi].op != OP_BRK) { brk_orig[wi] = code[wi].op; code[wi].op = OP_BRK; }
  }

  struct timespec t0, t1;
  clock_gettime(CLOCK_MONOTONIC, &t0);
  pc = 0;
  run();
  clock_gettime(CLOCK_MONOTONIC, &t1);
  double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) * 1e-9;

  int status = 0;
  if (err) { fprintf(stderr, "ERROR: %s at pc=%06X (cycle %llu)\n", errmsg, errpc, (unsigned long long)cyc); status = 1; }
  else if (cyc >= cyc_limit) { fprintf(stderr, "ERROR: cycle limit %llu reached at pc=%06X\n", (unsigned long long)cyc_limit, pc); status = 124; }
  else if (nrdviol || nunimpl || ntblwt) status = 2;
  if (nrdviol) fprintf(stderr, "WARNING: %llu reads of never-written RAM\n", (unsigned long long)nrdviol);
  if (nunimpl) fprintf(stderr, "WARNING: %llu accesses of unimplemented data memory\n", (unsigned long long)nunimpl);
  if (ntblwt) fprintf(stderr, "WARNING: %llu table writes ignored\n", (unsigned long long)ntblwt);

  sym_t *rs = find_sym("_result"), *es = find_sym("_expected");
  printf("result=");
  if (rs) printf("%u", dbg_rd16(rs->addr)); else printf("?");
  printf(" expected=");
  if (es) printf("%u", dbg_rd16(es->addr)); else printf("?");
  printf(" cycles=%llu\n", (unsigned long long)cyc);
  if (stackrep) {
    /* Stack high-water mark: the stack grows upward from W15 at the check symbol (main), and the
       RAM above it is only marked written once something was stored there. */
    if (sp_at_check == 0xFFFFFFFF) printf("stack=?\n");
    else {
      uint32_t top = a_splim ? (uint32_t)WR16(a_splim) + 2 : (uint32_t)dmsize;
      uint32_t hi = sp_at_check;
      for (uint32_t a = sp_at_check; a < top && a < dmsize; a++)
        if (!(attr[a] & (A_UNINIT | A_UNIMPL))) hi = a + 1;
      printf("stack=%u (bytes above W15 at %s, W15=0x%04X)\n", (unsigned)(hi - sp_at_check),
             checksym, (unsigned)sp_at_check);
    }
  }
  for (int i = 0; i < nprints; i++) {
    char nm[256]; int n = 2;
    snprintf(nm, sizeof nm, "%s", prints[i]);
    char *c = strchr(nm, ':');
    if (c) { *c = 0; n = atoi(c + 1); if (n < 1 || n > 8) n = 2; }
    sym_t *p = find_sym(nm);
    const char *label = nm[0] == '_' ? nm + 1 : nm;
    if (!p) { printf("%s=?\n", label); continue; }
    unsigned long long v = 0;
    for (int j = n - 1; j >= 0; j--) v = (v << 8) | (p->addr + j < dmsize ? dm[p->addr + j] : 0);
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
    for (unsigned j = 0; j < n; j++) printf(" %02X", a + j < dmsize ? dm[a + j] : 0);
    printf("\n");
  }
  if (stats)
    fprintf(stderr, "instructions=%llu cycles=%llu time=%.3fs MIPS=%.1f Mcycles/s=%.1f\n",
            (unsigned long long)icount, (unsigned long long)cyc, secs, (double)icount / secs / 1e6,
            (double)cyc / secs / 1e6);
  return status;
}
