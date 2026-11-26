/*
 * msp430x.inc - MSP430X (CPUX) support for msp430sim.  #included once from
 * msp430sim.c after the classic interpreter loops.  The classic core is not
 * touched by anything in here: CPUX has its own register file (XR), its own
 * pre-decoded instruction cache (xdc), its own decoder and its own
 * interpreter loops (msp430x_core.inc, included three times).
 *
 * References: MSP430x5xx/x6xx Family User's Guide SLAU208Q chapter 6 (CPUX)
 * and chapter 25 (MPY32); MSP430x2xx Family User's Guide SLAU144K chapter 4
 * (CPUX, used for the CPUXv1 timing option); SLAU367P chapter 4 (FR5xx/6xx,
 * its CPUX tables are identical to SLAU208).
 *
 * ---------------------------------------------------------------------------
 * Cycle tables (typed from the user's guides; see README.md for the choices)
 *
 * MSP430 (non-X) instructions executed by CPUX
 *   Format I  [src][Rm, PC, mem]          v2 SLAU208 T6-10    v1 SLAU144 T4-10
 *     Rn                                   1 3 4               1 2 4
 *     @Rn                                  2 4 5               2 3 5
 *     @Rn+                                 2 4 5               2 3 5
 *     #N                                   2 3 5               2 3 5
 *     x(Rn), EDE, &EDE                     3 5 6               3 3 6
 *     MOV, BIT, CMP with a memory destination: one cycle fewer (both).
 *   Format II [Rn @Rn @Rn+ #N X(Rn) EDE &EDE]
 *     RRA RRC SWPB SXT  v1,v2: 1 3 3 (3) 4 4 4   (#N is n/a in the table)
 *     PUSH              v1,v2: 3 3 3 3 4 4 4     (v1: X(SP) = 5)
 *     CALL              v2:    4 4 4 4 5 5 6     v1: 3 4 4 4 4 4 4 (X(SP) = 5)
 *   RETI v2 5, v1 3.  RET = MOV @SP+,PC (v2 4, v1 3).  Jumps 2.
 *
 * MSP430X extended instructions, Format I (T6-18 / T4-18), .B/.W | .A:
 *                        Rm        PC        mem
 *   v2 Rn               2|2       4|4       5|7
 *      @Rn              3|4       5|6       6|9
 *      @Rn+             3|4       5|6       6|9
 *      #N               3|3       4|4       6|8
 *      x(Rn),EDE,&EDE   4|5       6|7       7|10
 *   v1 Rn               2|2       3|3       5|7
 *      @Rn              3|4       3|4       6|9
 *      @Rn+             3|4       4|5       6|9
 *      #N               3|3       4|4       6|8
 *      x(Rn),EDE,&EDE   4|5       5|6       7|10
 *   mem dst: MOV, BIT, CMP -1 (.B/.W) / -2 (.A).  PC dst with #N, x(Rn), EDE,
 *   &EDE source: MOV, ADD, SUB -1.  Repeated Rn->Rm: n + 1.
 * MSP430X Format II (T6-17 / T4-17) [Rn @Rn @Rn+ #N X(Rn) EDE &EDE]
 *   RRAX/RRCX(.B/.W)   1+n 4 4 - 5 5 5     .A: 1+n 6 6 - 7 7 7  (v1 = v2)
 *   PUSHX(.B/.W)       4 4 4 4 5 5 5       .A v2: 5 6 6 5 7 7 7, v1: 5 6 6 6 7 7 7
 *   X(SP) for PUSHX and CALLA: +1
 *   CALLA v2           5 6 6 5 5 7 7       v1: 4 5 5 4 6 6 6
 *   PUSHM/POPM .W 2+n, .A 2+2n; RRCM/RRAM/RLAM/RRUM n.
 *   POPX = MOVX @SP+,dst (the format I table gives the T6-17 POPX row).
 *   SWPBX, SXTX, RRUX are not in the tables: timed like RRAX/RRCX.
 * Address instructions (T6-19 / T4-19)
 *   MOVA/BRA  v2: Rn->Rn 1, Rn->PC 3, Rn->mem 4, @Rn/@Rn+ ->Rm 3 ->PC 5,
 *                 #N->Rm 2 ->PC 3, x(Rn)/EDE/&EDE ->Rm 4 ->PC 6
 *             v1: Rn->Rn 1, Rn->PC 2, Rn->mem 4, @Rn/@Rn+ 3 (PC 3),
 *                 #N 2 (PC 3), x(Rn)/EDE/&EDE 4 (PC 4)
 *   CMPA/ADDA/SUBA  v2: Rn 1 (PC 3), #N 3 (PC 3);  v1: Rn 1 (PC 2), #N 3
 * ---------------------------------------------------------------------------
 */

#define XM20 0xFFFFFu
#define XMASK(SZ) ((SZ) == 0 ? 0xFFu : (SZ) == 1 ? 0xFFFFu : 0xFFFFFu)
#define XSH(SZ) ((SZ) == 0 ? 7 : (SZ) == 1 ? 15 : 19)
#define XMASKV(SZ) XMASK(SZ)
#define XSHV(SZ) XSH(SZ)
#define XINC(SZ, r) ((SZ) == 0 ? ((r) == 1 ? 2 : 1) : (SZ) == 1 ? 2 : 4)

typedef struct {
  u8 op;     /* XOP_xxx */
  u8 sreg;   /* source / single operand register */
  u8 dreg;
  u8 smode;  /* XS_xxx */
  u8 dmode;  /* XD_xxx */
  u8 cyc;
  u8 len;
  u8 hook;
  u8 sz;     /* 0 .B, 1 .W, 2 .A */
  u8 rpt;    /* repetition: (n-1) or 0x80|Rn */
  u8 zc;
  u8 aux;    /* opcode for the repeat paths, RRxM op */
  u8 psrc, pdst; /* data access positions (MPY result-timing check) */
  u32 sx, dx;
} xinsn_t;

enum { XS_REG = 0, XS_IMM, XS_ABS, XS_IDX16, XS_IDX20, XS_IND, XS_INC };
enum { XD_REG = 0, XD_ABS, XD_IDX16, XD_IDX20 };
enum {
  XOP_UNDEC = 0,
  XOP_ILL,
  XOP_JMPSELF,
  XOP_UNSUP, /* valid encoding that the simulator refuses (e.g. RPT + PUSHX) */
  XOP_J = 4, /* 4..11 */
  XOP_RRC = 12,
  XOP_RRA = 15,
  XOP_SWPB = 18,
  XOP_SXT = 21,
  XOP_PUSH = 24,
  XOP_CALL = 27,
  XOP_RETI,
  XOP_CALLA,
  XOP_PUSHM,
  XOP_POPM,
  XOP_RRM,
  XOP_F1RPT,
  XOP_F2RPT,
  XOP_F1 = 40, /* 40..75 */
};
#define XF1(opc, sz) (XOP_F1 + ((opc)-4) * 3 + (sz))

static u32 XR[16];
static int cpux_ver = 0; /* 0 classic, 1 CPUXv1 (SLAU144 timing), 2 CPUXv2 */
static xinsn_t *xdc;     /* 0x80000 entries, one per word */
static u8 *xwmap;        /* per word: bit0 = part of a decoded insn, bit1 = I/O */
static u32 xrd_hook_lim = 0; /* reads below this address call xrd_hook */
static u32 xcio_bp, xcio_buf;
static int xcio_valid = 0;

static ALWAYS_INLINE u32 xrd16raw(u32 a) {
  u16 v;
  a &= 0xFFFFEu;
  memcpy(&v, mem + a, 2);
  return v;
}

/* MSP430 (non-X) indexed address: Rn in the lower 64 KB -> 16-bit wrap,
 * otherwise 20-bit add of the sign-extended index (SLAU208 6.4.2.1/6.4.2.2) */
static ALWAYS_INLINE u32 xidx16(u32 r, u32 x) {
  if (LIKELY(!(r & 0xF0000u))) return (r + x) & 0xFFFF;
  return (r + (u32)(int32_t)(int16_t)x) & XM20;
}

static void xcode_inval(u32 a) {
  u32 w = a >> 1;
  xwmap[w] &= ~1;
  for (int i = 0; i < 4; i++) xdc[(w - i) & 0x7FFFF].op = XOP_UNDEC;
}

/* ALU for format I / address instructions; opc and sz constant after inlining */
static ALWAYS_INLINE u32 xalu(int opc, int sz, u32 s, u32 dv) {
  const u32 mask = XMASK(sz);
  const int sh = XSH(sz);
  u32 sr = XR[2];
  u32 t, r;
  switch (opc) {
    case 4: return s;                                         /* MOV */
    case 5: t = dv + s; break;                                /* ADD */
    case 6: t = dv + s + (sr & SR_C); break;                  /* ADDC */
    case 7: s = ~s & mask; t = dv + s + (sr & SR_C); break;   /* SUBC */
    case 8:
    case 9: s = ~s & mask; t = dv + s + 1; break;             /* SUB, CMP */
    case 10: { /* DADD (V cleared, as in the classic core) */
      u32 c = sr & SR_C;
      r = 0;
      for (int i = 0; i <= sh; i += 4) {
        u32 n = ((dv >> i) & 15) + ((s >> i) & 15) + c;
        if (n >= 10) { n = (n - 10) & 15; c = 1; } else c = 0;
        r |= n << i;
      }
      XR[2] = (sr & ~(SR_C | SR_Z | SR_N | SR_V)) | c | (r ? 0 : SR_Z) | (((r >> sh) & 1) << 2);
      return r;
    }
    case 11: /* BIT */
    case 15: /* AND */
      r = dv & s;
      XR[2] = (sr & ~(SR_C | SR_Z | SR_N | SR_V)) | (r ? SR_C : SR_Z) | (((r >> sh) & 1) << 2);
      return r;
    case 12: return dv & ~s & mask; /* BIC */
    case 13: return dv | s;         /* BIS */
    default:                        /* XOR */
      r = dv ^ s;
      XR[2] = (sr & ~(SR_C | SR_Z | SR_N | SR_V)) | (r ? SR_C : SR_Z) | (((r >> sh) & 1) << 2) |
              ((((s & dv) >> sh) & 1) << 8);
      return r;
  }
  r = t & mask;
  XR[2] = (sr & ~(SR_C | SR_Z | SR_N | SR_V)) | ((t >> (sh + 1)) & 1) | (r ? 0 : SR_Z) |
          (((r >> sh) & 1) << 2) | ((((~(dv ^ s) & (dv ^ r)) >> sh) & 1) << 8);
  return r;
}

static void xwreg_fn(int r, u32 v, u32 ipc) {
  if (r >= 4) XR[r] = v;
  else if (r == 0 || r == 1) XR[r] = v & 0xFFFFEu;
  else if (r == 2) {
    XR[2] = v & 0xFFFF;
    if (XR[2] & SR_CPUOFF) {
      fflush(stdout);
      fprintf(stderr, "CPUOFF set at pc=0x%x (no interrupt sources): stopping\n", ipc);
      do_exit(XR[12] & 0xFF);
    }
  }
}

/* One iteration of a register-register format I X instruction (repeat
 * path).  Returns 1 if the opcode does not affect C (MOV, BIC, BIS). */
static int xf1_exec_reg(int opc, int sz, int sreg, int dreg, u32 ipc) {
  const u32 m = XMASK(sz);
  u32 s = XR[sreg] & m, dv = XR[dreg] & m, r;
#define XF1R(SZ)                                          \
  switch (opc) {                                          \
    case 4: r = xalu(4, SZ, s, dv); break;                \
    case 5: r = xalu(5, SZ, s, dv); break;                \
    case 6: r = xalu(6, SZ, s, dv); break;                \
    case 7: r = xalu(7, SZ, s, dv); break;                \
    case 8: r = xalu(8, SZ, s, dv); break;                \
    case 9: r = xalu(9, SZ, s, dv); break;                \
    case 10: r = xalu(10, SZ, s, dv); break;              \
    case 11: r = xalu(11, SZ, s, dv); break;              \
    case 12: r = xalu(12, SZ, s, dv); break;              \
    case 13: r = xalu(13, SZ, s, dv); break;              \
    case 14: r = xalu(14, SZ, s, dv); break;              \
    default: r = xalu(15, SZ, s, dv); break;              \
  }
  if (sz == 0) { XF1R(0) } else if (sz == 1) { XF1R(1) } else { XF1R(2) }
#undef XF1R
  if (opc != 9 && opc != 11) xwreg_fn(dreg, r, ipc);
  return opc == 4 || opc == 12 || opc == 13;
}

/* One iteration of register-mode RRCX/SWPBX/RRAX/SXTX (repeat path) */
static void xf2_exec_reg(int op3, int sz, int reg, u32 ipc) {
  const u32 m = XMASK(sz);
  const int sh = XSH(sz);
  u32 v = XR[reg] & m, r;
  switch (op3) {
    case 0: /* RRC */
    case 2: /* RRA */
      r = op3 == 0 ? (v >> 1) | ((XR[2] & SR_C) << sh) : (v >> 1) | (v & (1u << sh));
      XR[2] = (XR[2] & ~(SR_C | SR_Z | SR_N | SR_V)) | (v & 1) | (r ? 0 : SR_Z) | (((r >> sh) & 1) << 2);
      break;
    case 1: /* SWPB */
      v = XR[reg];
      r = ((v >> 8) & 0xFF) | ((v & 0xFF) << 8) | (sz == 2 ? (v & 0xF0000u) : 0);
      break;
    default: /* SXT */
      r = (u32)(int32_t)(s8)(v & 0xFF) & XM20;
      XR[2] = (XR[2] & ~(SR_C | SR_Z | SR_N | SR_V)) | ((r & 0xFF) ? SR_C : SR_Z) | (((r >> 7) & 1) << 2);
      break;
  }
  xwreg_fn(reg, r, ipc);
}

/* ------------------------------------------------------------------------ */
/* Hardware multiplier engine: MPY32 (SLAU208 ch. 25) at any base, or MPY16
 * (SLAU049 ch. 7 semantics) at 0x130 for CPUX.  Register contents are kept
 * in the engine state and mirrored into mem[] after every write, so reads
 * need no hook (except in --mpy-check mode, which checks result timing). */

enum { MPYC_B = 0x1, MPYFRAC_B = 0x4, MPYSAT_B = 0x8, MPYOP1_32_B = 0x40, MPYOP2_32_B = 0x80,
       MPYDLYWRTEN_B = 0x100, MPYDLY32_B = 0x200 };
static int mpy_kind = -1;   /* -1 default per CPU, 0 none, 16, 32 */
static u32 mpy_base = 0;    /* 0 = default */

static struct {
  u32 op1, op2;
  uint64_t res;   /* raw (unshifted, unsaturated) RES3:RES2:RES1:RES0 */
  u16 sumext, ctl;
  int pend;       /* OP2L written, OP2H expected */
  uint64_t acc_base;
  u16 ctl_base;
  uint64_t t_rdy[5]; /* ready cycle of RES0..RES3, MPYC */
  uint64_t t_full;
  int started;
} M;
static unsigned long mpy_early_reads, mpy_early_writes;

static uint64_t mpy_view(void) {
  uint64_t v = M.res;
  const int frac = (M.ctl & MPYFRAC_B) != 0, c = M.ctl & MPYC_B;
  const int wide = (M.ctl & (MPYOP1_32_B | MPYOP2_32_B)) != 0;
  if (mpy_kind != 32) return v;
  if (frac) v <<= 1;
  if (M.ctl & MPYSAT_B) {
    if (!wide) { /* 32-bit saturation (RES1:RES0), RES3/RES2 unchanged */
      u32 lo = (u32)M.res, s = 0;
      int b31 = lo >> 31, b30 = (lo >> 30) & 1, hit = 1;
      if (!c && b31) s = 0x7FFFFFFFu;
      else if (c && !b31) s = 0x80000000u;
      else if (frac && !b31 && b30) s = 0x7FFFFFFFu;
      else if (frac && b31 && !b30) s = 0x80000000u;
      else hit = 0;
      if (hit) v = (M.res & 0xFFFFFFFF00000000ull) | s;
    } else {
      uint64_t r = M.res;
      int b63 = r >> 63, b62 = (r >> 62) & 1;
      if (!c && b63) v = 0x7FFFFFFFFFFFFFFFull;
      else if (c && !b63) v = 0x8000000000000000ull;
      else if (frac && !b63 && b62) v = 0x7FFFFFFFFFFFFFFFull;
      else if (frac && b63 && !b62) v = 0x8000000000000000ull;
    }
  }
  return v;
}

static void mpy_put(u32 off, u32 v) {
  mem[mpy_base + off] = v;
  mem[mpy_base + off + 1] = v >> 8;
}

static void mpy_mirror(void) {
  uint64_t v = mpy_view();
  static const u8 op1lo[] = {0x00, 0x02, 0x04, 0x06, 0x10, 0x14, 0x18, 0x1C};
  int n1 = mpy_kind == 32 ? 8 : 4;
  for (int i = 0; i < n1; i++) mpy_put(op1lo[i], M.op1 & 0xFFFF);
  mpy_put(0x08, M.op2 & 0xFFFF);
  mpy_put(0x0A, (u16)v);
  mpy_put(0x0C, (u16)(v >> 16));
  mpy_put(0x0E, M.sumext);
  if (mpy_kind != 32) return;
  for (int o = 0x12; o <= 0x1E; o += 4) mpy_put(o, M.op1 >> 16);
  mpy_put(0x20, M.op2 & 0xFFFF);
  mpy_put(0x22, M.op2 >> 16);
  mpy_put(0x24, (u16)v);
  mpy_put(0x26, (u16)(v >> 16));
  mpy_put(0x28, (u16)(v >> 32));
  mpy_put(0x2A, (u16)(v >> 48));
  mpy_put(0x2C, M.ctl);
}

static uint64_t sat64(uint64_t r, int c) {
  if (!c && (r >> 63)) return 0x7FFFFFFFFFFFFFFFull;
  if (c && !(r >> 63)) return 0x8000000000000000ull;
  return r;
}
static u32 sat32(u32 r, int c) {
  if (!c && (r >> 31)) return 0x7FFFFFFFu;
  if (c && !(r >> 31)) return 0x80000000u;
  return r;
}

/* Perform the operation selected by M.ctl on M.op1/M.op2 (SLAU208 25.2,
 * Table 25-4, Figure 25-5).  MPYC: MPY 0; MPYS sign; MAC carry of the
 * unsigned accumulation; MACS bit 33 (or 65) of the exact signed sum, i.e.
 * the bit that is compared with the sign for overflow detection. */
static void mpy_compute(void) {
  const int mode = (M.ctl >> 4) & 3, sgn = mode & 1, acc = mode & 2;
  const int w1 = (M.ctl & MPYOP1_32_B) && mpy_kind == 32, w2 = (M.ctl & MPYOP2_32_B) && mpy_kind == 32;
  int64_t a, b;
  int c;
  if (w1) a = sgn ? (int64_t)(int32_t)M.op1 : (int64_t)M.op1;
  else a = sgn ? (int64_t)(int16_t)M.op1 : (int64_t)(M.op1 & 0xFFFF);
  if (w2) b = sgn ? (int64_t)(int32_t)M.op2 : (int64_t)M.op2;
  else b = sgn ? (int64_t)(int16_t)M.op2 : (int64_t)(M.op2 & 0xFFFF);
  if (!w1 && !w2) {
    u32 p = (u32)(a * b), r;
    if (acc) {
      u32 base = (u32)M.res;
      if (mpy_kind == 32 && (M.ctl & MPYSAT_B)) base = sat32(base, M.ctl & MPYC_B);
      if (!sgn) {
        uint64_t s = (uint64_t)base + p;
        r = (u32)s;
        c = (int)(s >> 32);
        M.sumext = c;
      } else {
        int64_t s = (int64_t)(int32_t)base + (int64_t)(int32_t)p;
        r = (u32)s;
        c = (int)((s >> 32) & 1);
        M.sumext = (r >> 31) ? 0xFFFF : 0;
      }
    } else {
      r = p;
      c = sgn ? (int)(r >> 31) : 0;
      M.sumext = c ? 0xFFFF : 0;
    }
    /* RES3:RES2 of a 16x16 operation: not specified by SLAU208; the
     * simulator stores the SUMEXT value extended (0, 1 or FFFF FFFF) */
    u32 hi = M.sumext == 0xFFFF ? 0xFFFFFFFFu : M.sumext;
    M.res = r | ((uint64_t)hi << 32);
    if (mpy_kind == 32 && (M.ctl & MPYFRAC_B)) {
      unsigned v2 = (c << 1) | (r >> 31);
      M.sumext = v2 | ((v2 & 2) ? 0xFFFC : 0);
    }
  } else {
    uint64_t p = (uint64_t)(a * b), r;
    if (acc) {
      uint64_t base = M.res;
      if (M.ctl & MPYSAT_B) base = sat64(base, M.ctl & MPYC_B);
      r = base + p;
      int carry = r < base;
      if (!sgn) {
        c = carry;
        M.sumext = c;
      } else {
        c = carry ^ (int)(base >> 63) ^ (int)(p >> 63);
        M.sumext = (r >> 63) ? 0xFFFF : 0;
      }
    } else {
      r = p;
      c = sgn ? (int)(r >> 63) : 0;
      M.sumext = c ? 0xFFFF : 0;
    }
    M.res = r;
    if (M.ctl & MPYFRAC_B) {
      unsigned v2 = (c << 1) | (unsigned)(r >> 63);
      M.sumext = v2 | ((v2 & 2) ? 0xFFFC : 0);
    }
  }
  M.ctl = (M.ctl & ~MPYC_B) | (c & 1);
}

/* Result availability (Table 25-1 / 25-5 / 25-6) in cycles after the end of
 * the instruction that wrote OP2 (kind 0), OP2L (1) or OP2H (2). */
static void mpy_set_ready(int kind, uint64_t t) {
  static const u8 nrm[5][5] = {
      {3, 3, 4, 4, 3},   /* 8/16 x 8/16, OP2 */
      {3, 5, 6, 7, 7},   /* 24/32 x 8/16 OP2, and 8/16 x 24/32 OP2L */
      {0, 3, 4, 4, 4},   /* 8/16 x 24/32, OP2H */
      {3, 8, 10, 11, 11}, /* 24/32 x 24/32, OP2L */
      {0, 3, 5, 6, 6},   /* 24/32 x 24/32, OP2H */
  };
  static const u8 sat[5][5] = {
      {3, 3, 0, 0, 3}, {7, 7, 7, 7, 7}, {4, 4, 4, 4, 4}, {11, 11, 11, 11, 11}, {6, 6, 6, 6, 6},
  };
  int w1 = (M.ctl & MPYOP1_32_B) != 0, row;
  if (mpy_kind != 32) {
    /* MPY16 (SLAU049 7.2 / SLAU144 11.2): "The result is ready in three MCLK
     * cycles and can be read with the next instruction after writing to OP2,
     * except when using an indirect addressing mode" -- RESLO, RESHI, SUMEXT
     * only; no completion rule for later operand/result writes. */
    M.t_rdy[0] = M.t_rdy[1] = M.t_rdy[4] = t + 3;
    M.t_rdy[2] = M.t_rdy[3] = 0;
    M.t_full = 0;
    M.started = 1;
    return;
  }
  if (kind == 0) row = w1 ? 1 : 0;
  else if (kind == 1) row = w1 ? 3 : 1;
  else row = w1 ? 4 : 2;
  const u8 *tb = (M.ctl & MPYSAT_B) ? sat[row] : nrm[row];
  uint64_t full = 0;
  for (int i = 0; i < 5; i++) {
    uint64_t r = t + tb[i];
    if (kind == 2) { if (tb[i] && r > M.t_rdy[i]) M.t_rdy[i] = r; }
    else M.t_rdy[i] = r;
    if (M.t_rdy[i] > full) full = M.t_rdy[i];
  }
  M.t_full = full;
  M.started = 1;
}

static void mpy_chk_write(u32 off, u32 ipc) {
  /* MPY32 only (SLAU208 25.2.1 note); MPY16 has no such rule */
  if (!mpy_check || mpy_kind != 32 || !cpux_ver || !M.started || (M.ctl & MPYDLYWRTEN_B)) return;
  if (off == 0x22 && M.pend) return; /* OP2H completing an OP2L-started operation */
  if (g_cycles < M.t_full && off != 0x2C) {
    if (mpy_early_writes < 50)
      fprintf(stderr, "MPYCHK pc=0x%x write to MPY+0x%02x %llu cycle(s) before the result is complete\n",
              ipc, off, (unsigned long long)(M.t_full - g_cycles));
    mpy_early_writes++;
  }
}

/* A write to the multiplier block has been stored in mem[]; off is the byte
 * offset (word-aligned for word writes). */
static void mpy_write(u32 off, int bw, u32 ipc) {
  const u32 reg = off & ~1u;
  const int sgn = (M.ctl >> 4) & 1;
  u32 a = mpy_base + off;
  u32 val;
  const u32 merged = mem[mpy_base + reg] | (mem[mpy_base + reg + 1] << 8); /* word, or merged byte */
  if (bw && !(off & 1)) {
    val = mem[a];
    if (mpy_kind == 32 && sgn) val = (u32)(int32_t)(s8)val & 0xFFFF; /* byte in signed mode */
  } else {
    val = merged;
  }
  if (mpy_kind != 32 && reg >= 0x10) return; /* MPY16: nothing above 0x0E */
  mpy_chk_write(reg, ipc);
  switch (reg) {
    case 0x00: case 0x02: case 0x04: case 0x06:
    case 0x10: case 0x14: case 0x18: case 0x1C: {
      int mode = reg < 0x10 ? (int)(reg >> 1) : (int)((reg - 0x10) >> 2);
      M.ctl = (M.ctl & ~(0x30 | MPYOP1_32_B)) | (mode << 4);
      if (bw && !(off & 1) && mpy_kind == 32 && (mode & 1)) val = (u32)(int32_t)(s8)mem[a] & 0xFFFF;
      M.op1 = (M.op1 & 0xFFFF0000u) | val;
      break;
    }
    case 0x12: case 0x16: case 0x1A: case 0x1E:
      M.op1 = (M.op1 & 0xFFFF) | (val << 16);
      M.ctl |= MPYOP1_32_B;
      break;
    case 0x08:
      M.op2 = (M.op2 & 0xFFFF0000u) | val;
      M.ctl &= ~MPYOP2_32_B;
      M.pend = 0;
      mpy_compute();
      if (mpy_check) mpy_set_ready(0, g_cycles);
      break;
    case 0x20:
      M.op2 = (M.op2 & 0xFFFF0000u) | val;
      M.ctl |= MPYOP2_32_B;
      M.acc_base = M.res;
      M.ctl_base = M.ctl;
      M.pend = 1;
      mpy_compute();
      if (mpy_check) mpy_set_ready(1, g_cycles);
      break;
    case 0x22:
      M.op2 = (M.op2 & 0xFFFF) | (val << 16);
      if (M.pend) { /* complete the operation started by OP2L */
        M.res = M.acc_base;
        M.ctl = (M.ctl & ~MPYC_B) | (M.ctl_base & MPYC_B);
        M.pend = 0;
        mpy_compute();
        if (mpy_check) mpy_set_ready(2, g_cycles);
      }
      break;
    case 0x0A: case 0x0C: case 0x24: case 0x26: case 0x28: case 0x2A: {
      int sh = reg == 0x0A ? 0 : reg == 0x0C ? 16 : (int)(reg - 0x24) * 8;
      uint64_t m = 0xFFFFull << sh;
      if (bw) { /* byte write: only that byte of the raw result */
        int bs = sh + 8 * (off & 1);
        M.res = (M.res & ~(0xFFull << bs)) | ((uint64_t)mem[a] << bs);
      } else {
        M.res = (M.res & ~m) | ((uint64_t)val << sh);
      }
      break;
    }
    case 0x2C:
      if (mpy_kind == 32) M.ctl = (M.ctl & ~0x3FDu) | (merged & 0x3FD);
      break;
    default: /* SUMEXT (read-only) and unused offsets */
      break;
  }
  mpy_mirror();
}

static void mpy_init(void) {
  memset(&M, 0, sizeof(M));
  memset(mem + mpy_base, 0, mpy_kind == 32 ? 0x30 : 0x10);
  mpy_mirror();
}

/* --mpy-check: result register read before it is ready */
static void xrd_hook(u32 a, u32 ipc, uint64_t t) {
  if (!mpy_check || mpy_kind <= 0 || a < mpy_base || a >= mpy_base + (mpy_kind == 32 ? 0x2E : 0x10)) return;
  u32 off = (a - mpy_base) & ~1u;
  int idx;
  switch (off) {
    case 0x0A: case 0x24: idx = 0; break;
    case 0x0C: case 0x26: idx = 1; break;
    case 0x28: idx = 2; break;
    case 0x2A: idx = 3; break;
    case 0x0E: case 0x2C: idx = 4; break;
    default: return;
  }
  if (M.started && t < M.t_rdy[idx]) {
    if (mpy_early_reads < 50)
      fprintf(stderr, "MPYCHK pc=0x%x read of MPY+0x%02x %llu cycle(s) before the result is ready\n", ipc,
              off, (unsigned long long)(M.t_rdy[idx] - t));
    mpy_early_reads++;
  }
}

/* ------------------------------------------------------------------------ */
/* CPUX I/O, markers, CIO, syscalls                                         */

static void xmarker_start(void) {
  cyc_latch = g_cycles;
  if (mode_prof) prof_on = 1;
  if (mode_isr) isr_mark_gie = (XR[2] & SR_GIE) ? 1 : 0;
}

static void xmarker_stop(u32 ipc) {
  unsigned long long dd = (unsigned long long)(g_cycles - cyc_latch);
  fflush(stdout);
  if (opt_raw_markers) {
    printf("%llu", dd);
    fflush(stdout);
  } else {
    fprintf(stderr, "@cycles %llu\n", dd);
  }
  if (mode_prof) {
    prof_on = 0;
    prof_dump();
  }
  if (mode_isr && isr_mark_gie >= 0 && isr_mark_gie != ((XR[2] & SR_GIE) ? 1 : 0)) {
    fprintf(stderr, "GIEVIOL pc=0x%x GIE at start marker=%d, at stop marker=%d\n", ipc, isr_mark_gie,
            !isr_mark_gie);
    isr_gieviol++;
  }
}

static void xio_write(u32 a, int bw, u32 ipc) {
  if (mpy_kind > 0 && a >= mpy_base && a < mpy_base + (mpy_kind == 32 ? 0x30u : 0x10u)) {
    mpy_write(a - mpy_base, bw, ipc);
    return;
  }
  for (int i = 0; i < (bw ? 1 : 2); i++) {
    u32 p = a + i;
    switch (p) {
      case 0x1F0: xmarker_start(); break;
      case 0x1F1: xmarker_stop(ipc); break;
      case 0x1F2: putchar(mem[p]); break;
      case 0x1FF: do_exit(mem[p]); break;
      default: break;
    }
  }
}

static void xwr_slow(u32 a, int bw, u32 ipc) {
  u8 f = xwmap[a >> 1];
  if (f & 1) xcode_inval(a);
  if (f & 2) xio_write(a, bw, ipc);
}

static void xdo_cio(void) {
  u32 b = xcio_buf;
  unsigned cmd = mem[(b + 2) & XM20];
  u32 p0 = mem[(b + 3) & XM20] | (mem[(b + 4) & XM20] << 8);
  u32 p1 = mem[(b + 5) & XM20] | (mem[(b + 6) & XM20] << 8);
  int ret = -1;
  if (cmd == 0xF3) {
    FILE *f = (p0 == 2) ? stderr : stdout;
    for (unsigned i = 0; i < p1; i++) fputc(mem[(b + 11 + i) & XM20], f);
    if (f == stderr) fflush(stdout);
    ret = p1;
  } else if (cmd == 0xF2 || cmd == 0xF1) {
    ret = 0;
  }
  mem[b] = 0;
  mem[(b + 1) & XM20] = 0;
  mem[(b + 2) & XM20] = ret;
  mem[(b + 3) & XM20] = ret >> 8;
}

static void xdo_syscall(unsigned n) {
  switch (n) {
    case 1: do_exit(XR[12] & 0xFF); break;
    case 5: {
      FILE *f = ((XR[12] & 0xFFFF) == 2) ? stderr : stdout;
      for (unsigned i = 0; i < (XR[14] & 0xFFFF); i++) fputc(mem[(XR[13] + i) & XM20], f);
      XR[12] = XR[14] & 0xFFFF;
      break;
    }
    case 4: XR[12] = 0; break;
    case 3: XR[12] = 0; break;
    default: XR[12] = 0xFFFF; break;
  }
}

/* ISR checker (20-bit addresses) */
static ALWAYS_INLINE int xinrange(u32 pc) { return pc >= rng_lo && pc < rng_hi; }

static void xisr_rd(u32 a, int n, u32 ipc) {
  if (!xinrange(ipc)) return;
  if (trace_f) fprintf(trace_f, "M R %x\n", a);
  for (int i = 0; i < n; i++) {
    u32 b = (a + i) & XM20;
    if (!shvalid[b]) {
      if (isr_rdviol < 2000) fprintf(stderr, "RDVIOL pc=0x%x addr=0x%x sp=0x%x\n", ipc, b, XR[1]);
      isr_rdviol++;
    }
  }
}

static void xisr_wr(u32 a, int n, u32 ipc) {
  u32 sp = XR[1];
  int intr = (XR[2] & SR_GIE) != 0;
  int rng = xinrange(ipc);
  if (rng && trace_f) fprintf(trace_f, "M W %x\n", a);
  for (int i = 0; i < n; i++) {
    u32 b = (a + i) & XM20;
    int below = b < sp && b + isr_depth >= sp;
    shvalid[b] = !(below && intr);
    if (below && intr && b >= 0x200 && rng) {
      if (isr_wrviol < 2000) fprintf(stderr, "ISRVIOL pc=0x%x addr=0x%x sp=0x%x\n", ipc, b, sp);
      isr_wrviol++;
    }
  }
}

static void xisr_prestep(u32 ipc, uint64_t cyc) {
  int gie = (XR[2] & SR_GIE) ? 1 : 0;
  int intr = gie | isr_gie_prev;
  isr_gie_prev = gie;
  isr_intr_now = intr;
  if (trace_f && xinrange(ipc))
    fprintf(trace_f, "%x %x %x %x %x %x\n", ipc, XR[1], XR[12], XR[13], XR[14], XR[15]);
  if (intr) {
    u32 sp = XR[1];
    if (sp != last_inv_sp) {
      for (unsigned i = 1; i <= isr_depth; i++) shvalid[(sp - i) & XM20] = 0;
      last_inv_sp = sp;
    }
  } else {
    last_inv_sp = 0x200000;
  }
  if (gie) {
    if (!gie_was_on) {
      uint64_t len = cyc - gie_off_start;
      if (gie_off_start && len > gie_off_max && xinrange(ipc)) {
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
/* Decoder                                                                  */

enum { XC_REG = 0, XC_IND, XC_INC, XC_IMM, XC_IDX, XC_SYM, XC_ABS };
#define XC5(c) ((c) >= XC_IDX ? XC_IDX : (c))

static const u8 xc_f1[3][5][3] = {
    {{0}},
    /* v1, SLAU144 Table 4-10: [src][Rm, PC, mem] */
    {{1, 2, 4}, {2, 3, 5}, {2, 3, 5}, {2, 3, 5}, {3, 3, 6}},
    /* v2, SLAU208 Table 6-10 */
    {{1, 3, 4}, {2, 4, 5}, {2, 4, 5}, {2, 3, 5}, {3, 5, 6}},
};
static const u8 xc_f2[3][3][7] = {
    {{0}},
    /* v1, SLAU144 Table 4-9: RRx, PUSH, CALL x [Rn @Rn @Rn+ #N X(Rn) EDE &EDE] */
    {{1, 3, 3, 3, 4, 4, 4}, {3, 3, 3, 3, 4, 4, 4}, {3, 4, 4, 4, 4, 4, 4}},
    /* v2, SLAU208 Table 6-9 */
    {{1, 3, 3, 3, 4, 4, 4}, {3, 3, 3, 3, 4, 4, 4}, {4, 4, 4, 4, 5, 5, 6}},
};
static const u8 xc_x1[3][5][3][2] = {
    {{{0}}},
    /* v1, SLAU144 Table 4-18: [src][Rm, PC, mem][.B/.W, .A] */
    {{{2, 2}, {3, 3}, {5, 7}},
     {{3, 4}, {3, 4}, {6, 9}},
     {{3, 4}, {4, 5}, {6, 9}},
     {{3, 3}, {4, 4}, {6, 8}},
     {{4, 5}, {5, 6}, {7, 10}}},
    /* v2, SLAU208 Table 6-18 */
    {{{2, 2}, {4, 4}, {5, 7}},
     {{3, 4}, {5, 6}, {6, 9}},
     {{3, 4}, {5, 6}, {6, 9}},
     {{3, 3}, {4, 4}, {6, 8}},
     {{4, 5}, {6, 7}, {7, 10}}},
};
/* RRAX/RRCX(/SWPBX/SXTX) [.B/.W, .A][Rn @Rn @Rn+ #N X(Rn) EDE &EDE]; #N n/a */
static const u8 xc_x2rr[2][7] = {{2, 4, 4, 4, 5, 5, 5}, {2, 6, 6, 6, 7, 7, 7}};
static const u8 xc_pushx[3][2][7] = {
    {{0}},
    {{4, 4, 4, 4, 5, 5, 5}, {5, 6, 6, 6, 7, 7, 7}}, /* v1 Table 4-17 */
    {{4, 4, 4, 4, 5, 5, 5}, {5, 6, 6, 5, 7, 7, 7}}, /* v2 Table 6-17 */
};
static const u8 xc_calla[3][7] = {{0}, {4, 5, 5, 4, 6, 6, 6}, {5, 6, 6, 5, 5, 7, 7}};

static ALWAYS_INLINE u32 xfetch(u32 a) { return xrd16raw(a & XM20); }

/* MSP430 symbolic address: index word at 'base' (SLAU208 6.4.3.1/6.4.3.2) */
static u32 xsym16(u32 base, u32 xw) {
  if (!(base & 0xF0000u)) return (base + xw) & 0xFFFF;
  return (base + (u32)(int32_t)(int16_t)xw) & XM20;
}

/* Decode a source / single operand.  isx: MSP430X rules (hi = bits 19:16 of
 * the index/immediate/address from the extension word).  rmw: format II
 * read-modify-write (#N refers to the code word).  *words counts the index
 * words.  Returns the timing category. */
static int xdec_src(int reg, int as, int sz, u32 *ext, xinsn_t *d, int isx, u32 hi, int rmw, int *words,
                    u32 opword_addr) {
  const u32 mask = XMASK(sz);
  d->sreg = reg;
  if (reg == 3) {
    static const u32 cg3[4] = {0, 1, 2, 0xFFFFFu};
    d->smode = XS_IMM;
    d->sx = cg3[as] & mask;
    return XC_REG;
  }
  if (reg == 2 && as >= 2) {
    d->smode = XS_IMM;
    d->sx = (as == 2) ? 4 : 8;
    return XC_REG;
  }
  switch (as) {
    case 0:
      d->smode = XS_REG;
      return XC_REG;
    case 1: {
      u32 xw = xfetch(*ext), at = *ext;
      u32 x20 = (hi << 16) | xw;
      int cat;
      if (reg == 2) {
        d->smode = XS_ABS;
        d->sx = isx ? x20 : xw;
        cat = XC_ABS;
      } else if (reg == 0) {
        d->smode = XS_ABS;
        d->sx = isx ? ((at + x20) & XM20) : xsym16(at, xw);
        cat = XC_SYM;
      } else {
        d->smode = isx ? XS_IDX20 : XS_IDX16;
        d->sx = isx ? x20 : xw;
        cat = XC_IDX;
      }
      *ext = (*ext + 2) & XM20;
      (*words)++;
      return cat;
    }
    case 2:
      if (reg == 0) { /* @PC: the word after the opcode word */
        d->smode = XS_ABS;
        d->sx = (opword_addr + 2) & XM20;
      } else {
        d->smode = XS_IND;
      }
      return XC_IND;
    default:
      if (reg == 0) { /* #N */
        if (rmw) {
          d->smode = XS_ABS;
          d->sx = *ext;
        } else {
          d->smode = XS_IMM;
          d->sx = (isx ? ((hi << 16) | xfetch(*ext)) : xfetch(*ext)) & mask;
        }
        *ext = (*ext + 2) & XM20;
        (*words)++;
        return XC_IMM;
      }
      d->smode = XS_INC;
      return XC_INC;
  }
}

/* destination; returns 0 = Rm, 1 = PC, 2 = memory */
static int xdec_dst(int reg, int ad, u32 *ext, xinsn_t *d, int isx, u32 hi, int *words) {
  d->dreg = reg;
  if (!ad) {
    d->dmode = XD_REG;
    return reg == 0 ? 1 : 0;
  }
  u32 xw = xfetch(*ext), at = *ext, x20 = (hi << 16) | xw;
  if (reg == 0) {
    d->dmode = XD_ABS;
    d->dx = isx ? ((at + x20) & XM20) : xsym16(at, xw);
  } else if (reg == 2 || reg == 3) {
    d->dmode = XD_ABS;
    d->dx = isx ? x20 : xw;
  } else {
    d->dmode = isx ? XD_IDX20 : XD_IDX16;
    d->dx = isx ? x20 : xw;
  }
  *ext = (*ext + 2) & XM20;
  (*words)++;
  return 2;
}

static int x_isreadsrc(int smode) { return smode != XS_REG && smode != XS_IMM; }

static void xdecode(u32 pc) {
  xinsn_t *d = &xdc[pc >> 1];
  const int v = cpux_ver;
  u32 w = xfetch(pc);
  u32 ext = (pc + 2) & XM20;
  memset(d, 0, sizeof(*d));
  d->op = XOP_ILL;
  d->cyc = 1;
  if (w >= 0x1800 && w < 0x2000) { /* extension word */
    const u32 e = w;
    const int al = (e >> 6) & 1;
    u32 opa = ext;
    w = xfetch(opa);
    ext = (opa + 2) & XM20;
    if (w >= 0x4000) { /* extended format I */
      int opc = w >> 12, sreg = (w >> 8) & 15, ad = (w >> 7) & 1, bw = (w >> 6) & 1, as = (w >> 4) & 3;
      int dreg = w & 15, sz, words = 0;
      if (al && !bw) sz = 1;
      else if (al && bw) sz = 0;
      else if (!al && bw) sz = 2;
      else goto done; /* A/L = B/W = 0: reserved */
      d->sz = sz;
      if (as == 0 && ad == 0) { /* register mode extension word */
        int zc = (e >> 8) & 1, rptreg = (e >> 7) & 1, n1 = e & 15;
        d->sreg = sreg;
        d->dreg = dreg;
        d->smode = XS_REG;
        d->dmode = XD_REG;
        d->cyc = xc_x1[v][XC_REG][dreg == 0 ? 1 : 0][sz == 2];
        if (zc || rptreg || n1) {
          d->op = XOP_F1RPT;
          d->aux = opc;
          d->zc = zc;
          d->rpt = rptreg ? (0x80 | n1) : n1;
        } else {
          d->op = XF1(opc, sz);
        }
      } else {
        u32 hs = (e >> 7) & 15, hd = e & 15;
        int sc = xdec_src(sreg, as, sz, &ext, d, 1, hs, 0, &words, opa);
        int sw = words;
        int dc = xdec_dst(dreg, ad, &ext, d, 1, hd, &words);
        int cy = xc_x1[v][XC5(sc)][dc][sz == 2];
        if (dc == 2 && (opc == 4 || opc == 9 || opc == 11)) cy -= (sz == 2) ? 2 : 1;
        if (dc == 1 && (sc == XC_IMM || XC5(sc) == XC_IDX) && (opc == 4 || opc == 5 || opc == 8)) cy -= 1;
        d->cyc = cy;
        d->op = XF1(opc, sz);
        d->psrc = 2 + sw + 1;
        d->pdst = 2 + sw + (x_isreadsrc(d->smode) ? (sz == 2 ? 2 : 1) : 0) + (words - sw) + 1;
      }
    } else if (w >= 0x1000 && w < 0x1280) { /* extended format II */
      int op3 = (w >> 7) & 7, bw = (w >> 6) & 1, as = (w >> 4) & 3, reg = w & 15, sz, words = 0;
      if (op3 == 1 || op3 == 3) { /* SWPBX, SXTX */
        if (bw) goto done;
        sz = al ? 1 : 2;
      } else if (al && !bw) sz = 1;
      else if (al && bw) sz = 0;
      else if (!al && bw) sz = 2;
      else goto done;
      d->sz = sz;
      if (as == 0) { /* register mode extension word */
        int zc = (e >> 8) & 1, rptreg = (e >> 7) & 1, n1 = e & 15;
        d->sreg = reg;
        d->smode = XS_REG;
        if (op3 == 4) { /* PUSHX Rn */
          d->cyc = xc_pushx[v][sz == 2][XC_REG];
          d->op = (rptreg || n1) ? XOP_UNSUP : XOP_PUSH + sz;
        } else {
          d->cyc = xc_x2rr[sz == 2][XC_REG];
          if (zc || rptreg || n1) {
            d->op = XOP_F2RPT;
            d->aux = op3;
            d->zc = zc;
            d->rpt = rptreg ? (0x80 | n1) : n1;
          } else {
            static const u8 base[4] = {XOP_RRC, XOP_SWPB, XOP_RRA, XOP_SXT};
            d->op = base[op3] + sz;
          }
        }
      } else {
        /* bits 19:16 of the operand: extension word bits 10:7, as encoded by
         * GNU as (SLAU208 Figure 6-31 shows bits 3:0; see README) */
        u32 hs = (e >> 7) & 15;
        int sc = xdec_src(reg, as, sz, &ext, d, 1, hs, op3 != 4, &words, opa);
        d->psrc = 2 + words + 1;
        if (op3 == 4) {
          d->op = XOP_PUSH + sz;
          d->cyc = xc_pushx[v][sz == 2][sc] + (sc == XC_IDX && reg == 1);
        } else {
          static const u8 base[4] = {XOP_RRC, XOP_SWPB, XOP_RRA, XOP_SXT};
          d->op = base[op3] + sz;
          d->cyc = xc_x2rr[sz == 2][sc];
        }
      }
    }
    goto done;
  }
  if (w >= 0x4000) { /* MSP430 format I */
    int opc = w >> 12, sreg = (w >> 8) & 15, ad = (w >> 7) & 1, bw = (w >> 6) & 1, as = (w >> 4) & 3;
    int dreg = w & 15, sz = bw ? 0 : 1, words = 0;
    int sc = xdec_src(sreg, as, sz, &ext, d, 0, 0, 0, &words, pc);
    int sw = words;
    int dc = xdec_dst(dreg, ad, &ext, d, 0, 0, &words);
    d->sz = sz;
    d->op = XF1(opc, sz);
    d->cyc = xc_f1[v][XC5(sc)][dc] - ((dc == 2 && (opc == 4 || opc == 9 || opc == 11)) ? 1 : 0);
    d->psrc = 1 + sw + 1;
    d->pdst = 1 + sw + (x_isreadsrc(d->smode) ? 1 : 0) + (words - sw) + 1;
  } else if (w >= 0x2000) { /* jumps */
    int cond = (w >> 10) & 7, off = w & 0x3FF;
    if (off & 0x200) off -= 0x400;
    d->sx = (pc + 2 + 2 * off) & XM20;
    d->op = (w == 0x3FFF) ? XOP_JMPSELF : XOP_J + cond;
    d->cyc = 2;
  } else if (w >= 0x1000 && w < 0x1300) { /* MSP430 format II */
    int op3 = (w >> 7) & 7, bw = (w >> 6) & 1, as = (w >> 4) & 3, reg = w & 15, words = 0;
    int kind = op3 == 4 ? 1 : op3 == 5 ? 2 : 0;
    if (op3 == 1 || op3 == 3 || op3 == 5) bw = 0;
    int sz = bw ? 0 : 1;
    int sc = xdec_src(reg, as, sz, &ext, d, 0, 0, op3 <= 3, &words, pc);
    static const u8 base[6] = {XOP_RRC, XOP_SWPB, XOP_RRA, XOP_SXT, XOP_PUSH, XOP_CALL};
    d->sz = sz;
    d->op = op3 == 5 ? XOP_CALL : base[op3] + sz;
    d->cyc = xc_f2[v][kind][sc];
    if (v == 1 && kind && sc == XC_IDX && reg == 1) d->cyc = 5;
    d->psrc = 1 + words + 1;
  } else if (w == 0x1300) {
    d->op = XOP_RETI;
    d->cyc = v == 2 ? 5 : 3;
  } else if (w >= 0x1340 && w < 0x13C0) { /* CALLA */
    int sub = (w >> 4) & 15, r = w & 15, cat = -1;
    d->sz = 2;
    d->sreg = r;
    switch (sub) {
      case 4: d->smode = XS_REG; cat = XC_REG; break;
      case 5: {
        u32 xw = xfetch(ext);
        if (r == 0) { d->smode = XS_ABS; d->sx = (ext + (u32)(int32_t)(int16_t)xw) & XM20; cat = XC_SYM; }
        else { d->smode = XS_IDX20; d->sx = (u32)(int32_t)(int16_t)xw & XM20; cat = XC_IDX; }
        ext = (ext + 2) & XM20;
        break;
      }
      case 6: d->smode = XS_IND; cat = XC_IND; break;
      case 7: d->smode = XS_INC; cat = XC_INC; break;
      case 8: d->smode = XS_ABS; d->sx = ((u32)r << 16) | xfetch(ext); ext = (ext + 2) & XM20; cat = XC_ABS; break;
      case 9: d->smode = XS_ABS; d->sx = (ext + (((u32)r << 16) | xfetch(ext))) & XM20; ext = (ext + 2) & XM20; cat = XC_SYM; break;
      case 11: d->smode = XS_IMM; d->sx = ((u32)r << 16) | xfetch(ext); ext = (ext + 2) & XM20; cat = XC_IMM; break;
      default: break;
    }
    if (cat >= 0) {
      d->op = XOP_CALLA;
      d->cyc = xc_calla[v][cat] + (cat == XC_IDX && r == 1);
      d->psrc = (sub == 6 || sub == 7) ? 2 : 3;
    }
  } else if (w >= 0x1400 && w < 0x1800) { /* PUSHM / POPM */
    int sub = (w >> 8) & 3, n = ((w >> 4) & 15) + 1;
    d->sz = (sub & 1) ? 1 : 2;
    d->op = (sub & 2) ? XOP_POPM : XOP_PUSHM;
    d->sreg = w & 15;
    d->sx = n;
    d->cyc = 2 + n * (d->sz == 2 ? 2 : 1);
  } else if (w < 0x1000) { /* address instructions, RRxM */
    int id = (w >> 4) & 15, s = (w >> 8) & 15, r = w & 15;
    int pcd = (r == 0);
    d->sz = 2;
    d->sreg = s;
    d->dreg = r;
    switch (id) {
      case 0: /* MOVA @Rsrc,Rdst */
      case 1: /* MOVA @Rsrc+,Rdst */
        d->op = XF1(4, 2);
        d->smode = id ? XS_INC : XS_IND;
        d->dmode = XD_REG;
        d->cyc = pcd ? (v == 2 ? 5 : 3) : 3;
        d->psrc = 2;
        break;
      case 2: /* MOVA &abs20,Rdst */
        d->op = XF1(4, 2);
        d->smode = XS_ABS;
        d->sx = ((u32)s << 16) | xfetch(ext);
        ext = (ext + 2) & XM20;
        d->dmode = XD_REG;
        d->cyc = pcd ? (v == 2 ? 6 : 4) : 4;
        d->psrc = 3;
        break;
      case 3: { /* MOVA z16(Rsrc),Rdst */
        u32 xw = xfetch(ext);
        d->op = XF1(4, 2);
        if (s == 0) { d->smode = XS_ABS; d->sx = (ext + (u32)(int32_t)(int16_t)xw) & XM20; }
        else { d->smode = XS_IDX20; d->sx = (u32)(int32_t)(int16_t)xw & XM20; }
        ext = (ext + 2) & XM20;
        d->dmode = XD_REG;
        d->cyc = pcd ? (v == 2 ? 6 : 4) : 4;
        d->psrc = 3;
        break;
      }
      case 4: /* RRxM.A */
      case 5: /* RRxM.W */
        d->op = XOP_RRM;
        d->aux = (w >> 8) & 3;
        d->sx = ((w >> 10) & 3) + 1;
        d->sz = id == 4 ? 2 : 1;
        d->cyc = d->sx;
        break;
      case 6: /* MOVA Rsrc,&abs20 */
        d->op = XF1(4, 2);
        d->smode = XS_REG;
        d->dmode = XD_ABS;
        d->dx = ((u32)r << 16) | xfetch(ext);
        ext = (ext + 2) & XM20;
        d->cyc = 4;
        break;
      case 7: { /* MOVA Rsrc,z16(Rdst) */
        u32 xw = xfetch(ext);
        d->op = XF1(4, 2);
        d->smode = XS_REG;
        if (r == 0) { d->dmode = XD_ABS; d->dx = (ext + (u32)(int32_t)(int16_t)xw) & XM20; }
        else { d->dmode = XD_IDX20; d->dx = (u32)(int32_t)(int16_t)xw & XM20; }
        ext = (ext + 2) & XM20;
        d->cyc = 4;
        break;
      }
      case 8: case 9: case 10: case 11: { /* MOVA/CMPA/ADDA/SUBA #imm20,Rdst */
        static const u8 opcs[4] = {4, 9, 5, 8};
        d->op = XF1(opcs[id - 8], 2);
        d->smode = XS_IMM;
        d->sx = ((u32)s << 16) | xfetch(ext);
        ext = (ext + 2) & XM20;
        d->dmode = XD_REG;
        d->cyc = id == 8 ? (pcd ? 3 : 2) : 3;
        if (id == 8 && pcd && d->sx == pc) d->op = XOP_JMPSELF; /* BRA #$ (large-model _exit) */
        break;
      }
      default: { /* 12..15: MOVA/CMPA/ADDA/SUBA Rsrc,Rdst */
        static const u8 opcs[4] = {4, 9, 5, 8};
        d->op = XF1(opcs[id - 12], 2);
        d->smode = XS_REG;
        d->dmode = XD_REG;
        d->cyc = pcd ? (v == 2 ? 3 : 2) : 1;
        break;
      }
    }
  }
done:
  d->len = (ext - pc) & XM20;
  if (d->len == 0 || d->len > 8) d->len = 2;
  for (u32 a = pc, i = 0; i < d->len; a = (a + 2) & XM20, i += 2) xwmap[a >> 1] |= 1;
  if (xcio_valid && opt_sys && pc == xcio_bp) d->hook = 1;
}

/* ------------------------------------------------------------------------ */
/* Interpreter loops                                                        */

#define MODE 0
#define XRUN_FN xrun_plain
#include "msp430x_core.inc"
#undef MODE
#undef XRUN_FN

#define MODE 1
#define XRUN_FN xrun_prof
#include "msp430x_core.inc"
#undef MODE
#undef XRUN_FN

#define MODE 2
#define XRUN_FN xrun_isr
#include "msp430x_core.inc"
#undef MODE
#undef XRUN_FN

/* ------------------------------------------------------------------------ */
/* ELF: CPU type detection (.MSP430.attributes / e_flags)                   */

static unsigned uleb(const u8 **p, const u8 *end) {
  unsigned v = 0, sh = 0;
  while (*p < end) {
    u8 b = *(*p)++;
    v |= (unsigned)(b & 0x7F) << sh;
    sh += 7;
    if (!(b & 0x80)) break;
  }
  return v;
}

/* Returns 1 for an MSP430X ELF, 0 for classic.  Fills *code_model and
 * *data_model (1 small, 2 large, 3 restricted; 0 unknown). */
static int elf_detect_cpux(const u8 *b, long sz, int *code_model, int *data_model) {
  u32 shoff = le32(b + 32), eflags = le32(b + 36);
  unsigned shentsize = le16(b + 46), shnum = le16(b + 48);
  int isa = 0;
  *code_model = *data_model = 0;
  for (unsigned i = 0; shoff && i < shnum; i++) {
    const u8 *sh = b + shoff + i * shentsize;
    if ((const u8 *)sh + 40 > b + sz) break;
    if (le32(sh + 4) != 0x70000003) continue; /* SHT_MSP430_ATTRIBUTES */
    const u8 *p = b + le32(sh + 16), *end = p + le32(sh + 20);
    if (end > b + sz || p >= end || *p != 'A') continue;
    p++;
    while (p + 4 < end) {
      u32 sublen = le32(p);
      const u8 *subend = p + sublen;
      if (sublen < 5 || subend > end) break;
      const u8 *q = p + 4;
      int mspabi = !strcmp((const char *)q, "mspabi");
      q += strlen((const char *)q) + 1;
      while (mspabi && q + 5 <= subend) {
        unsigned tag = *q++;
        u32 len = le32(q);
        const u8 *tend = q - 1 + len;
        q += 4;
        if (tag != 1 || tend > subend) break; /* only file attributes */
        while (q < tend) {
          unsigned t = uleb(&q, tend);
          if (t == 4 || t == 6 || t == 8) {
            unsigned val = uleb(&q, tend);
            if (t == 4) isa = val;
            if (t == 6) *code_model = val;
            if (t == 8) *data_model = val;
          } else if (t == 5 || (t >= 32 && (t & 1))) {
            while (q < tend && *q) q++;
            q++;
          } else {
            uleb(&q, tend);
          }
        }
        q = tend;
      }
      p = subend;
    }
  }
  if (isa) return isa == 2;
  return (eflags & 0xFF) == 45; /* E_MSP430_MACH_MSP430X */
}

static u32 xload_elf(const u8 *b, long sz, const char *fn) {
  u32 entry = le32(b + 24), phoff = le32(b + 28), shoff = le32(b + 32);
  unsigned phentsize = le16(b + 42), phnum = le16(b + 44);
  unsigned shentsize = le16(b + 46), shnum = le16(b + 48);
  for (unsigned i = 0; i < phnum; i++) {
    const u8 *ph = b + phoff + i * phentsize;
    if (le32(ph) != 1) continue;
    u32 off = le32(ph + 4), paddr = le32(ph + 12), filesz = le32(ph + 16);
    if (!filesz) continue;
    if (paddr + filesz > 0x100000 || off + filesz > (u32)sz) {
      fprintf(stderr, "%s: segment at 0x%x size 0x%x does not fit the 1 MB address space\n", fn, paddr,
              filesz);
      exit(126);
    }
    memcpy(mem + paddr, b + off, filesz);
  }
  for (unsigned i = 0; shoff && i < shnum; i++) {
    const u8 *sh = b + shoff + i * shentsize;
    if (le32(sh + 4) != 2) continue;
    u32 symoff = le32(sh + 16), symsz = le32(sh + 20), link = le32(sh + 24), entsz = le32(sh + 36);
    const u8 *strsh = b + shoff + link * shentsize;
    const char *str = (const char *)b + le32(strsh + 16);
    int have_bp = 0, have_buf = 0;
    for (u32 o = 0; entsz && o + entsz <= symsz; o += entsz) {
      const u8 *s = b + symoff + o;
      const char *name = str + le32(s);
      if (!strcmp(name, "C$$IO$$")) { xcio_bp = le32(s + 4) & XM20; have_bp = 1; }
      if (!strcmp(name, "__CIOBUF__")) { xcio_buf = le32(s + 4) & XM20; have_buf = 1; }
    }
    xcio_valid = have_bp && have_buf;
  }
  u32 rv = xrd16raw(0xFFFE);
  if (rv == 0 || rv == 0xFFFF) rv = entry & XM20;
  return rv;
}

/* Set up and run the CPUX machine (does not return) */
static void cpux_run(const u8 *b, long sz, const char *fn) {
  xdc = calloc(0x80000, sizeof(xinsn_t));
  xwmap = calloc(0x80000, 1);
  if (!xdc || !xwmap) { perror("calloc"); exit(126); }
  memset(XR, 0, sizeof(XR));
  XR[0] = xload_elf(b, sz, fn);
  if (mpy_kind < 0) mpy_kind = (cpux_ver == 2) ? 32 : 16;
  if (!opt_hwmult) mpy_kind = 0;
  if (!mpy_base) mpy_base = (mpy_kind == 32 && cpux_ver == 2) ? 0x4C0 : 0x130;
  for (u32 a = 0x1F0; a < 0x200; a += 2) xwmap[a >> 1] |= 2;
  if (mpy_kind > 0) {
    u32 n = mpy_kind == 32 ? 0x30 : 0x10;
    for (u32 a = mpy_base; a < mpy_base + n; a += 2) xwmap[a >> 1] |= 2;
    mpy_init();
    if (mpy_check) xrd_hook_lim = mpy_base + n;
  }
  if (mode_isr) {
    const char *e = getenv("ISR_GIE");
    if (e && strcmp(e, "0")) XR[2] = SR_GIE;
    if (!getenv("ISR_HI")) rng_hi = 0x100000; /* whole 1 MB by default */
  }
  if (mode_prof && getenv("MSP_PROF_ALL")) prof_on = 1;
  clock_gettime(CLOCK_MONOTONIC, &t_start);
  if (mode_isr) xrun_isr();
  else if (mode_prof) xrun_prof();
  else xrun_plain();
  fflush(stdout);
  fprintf(stderr, "\nSimulation hit cycle limit (%llu)\n", (unsigned long long)g_limit);
  do_exit(124);
}
