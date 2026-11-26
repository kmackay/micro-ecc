/* Interpreter loop, included three times from msp430sim.c with
 * MODE = 0 (plain), 1 (profiler), 2 (ISR checker) and RUN_FN = function name.
 * Cycle accounting: an instruction's cycles are added before it executes,
 * so I/O side effects (markers) see the count at the end of the instruction. */

#if MODE == 2
#define CHK_RD(a, n) isr_rd((a), (n), ipc)
#define CHK_WR(a, n) isr_wr((a), (n), ipc)
#else
#define CHK_RD(a, n) ((void)0)
#define CHK_WR(a, n) ((void)0)
#endif

#define SYNC()        \
  do {                \
    g_cycles = cyc;   \
    g_insns = nins;   \
  } while (0)

#define RD16(a)                 \
  ({                            \
    u16 rA16_ = (a) & 0xFFFE;   \
    u16 rV16_;                  \
    CHK_RD(rA16_, 2);            \
    memcpy(&rV16_, mem + rA16_, 2); \
    rV16_;                      \
  })
#define RD8(a)          \
  ({                    \
    u16 a8_ = (a);      \
    CHK_RD(a8_, 1);     \
    (u16)mem[a8_];      \
  })
#define RDB(a, BW) ((BW) ? RD8(a) : RD16(a))

#define WR16(a, v)                                        \
  do {                                                    \
    u16 wa_ = (a) & 0xFFFE;                               \
    u16 wv_ = (v);                                        \
    CHK_WR(wa_, 2);                                       \
    if (UNLIKELY((wa_ & 0xFF00) == 0x0100)) {             \
      u16 se_ = rd16raw(0x13E);                           \
      memcpy(mem + wa_, &wv_, 2);                         \
      SYNC();                                             \
      io_write(wa_, 0, ipc, se_);                         \
    } else {                                              \
      memcpy(mem + wa_, &wv_, 2);                         \
      if (UNLIKELY(codemap[wa_ >> 1])) code_inval(wa_);   \
    }                                                     \
  } while (0)
#define WR8(a, v)                                         \
  do {                                                    \
    u16 wa_ = (a);                                        \
    CHK_WR(wa_, 1);                                       \
    if (UNLIKELY((wa_ & 0xFF00) == 0x0100)) {             \
      u16 se_ = rd16raw(0x13E);                           \
      mem[wa_] = (v);                                     \
      SYNC();                                             \
      io_write(wa_, 1, ipc, se_);                         \
    } else {                                              \
      mem[wa_] = (v);                                     \
      if (UNLIKELY(codemap[wa_ >> 1])) code_inval(wa_);   \
    }                                                     \
  } while (0)
#define WRB(a, v, BW)        \
  do {                       \
    if (BW) WR8(a, v);       \
    else WR16(a, v);         \
  } while (0)

#define WREG(r, v)                                                     \
  do {                                                                 \
    int wrg_ = (r);                                                      \
    if (LIKELY(wrg_ >= 4)) R[wrg_] = (v);                                  \
    else {                                                             \
      wreg_special(wrg_, (v));                                           \
      if (wrg_ == 2 && UNLIKELY(R[2] & SR_CPUOFF)) {                     \
        SYNC();                                                        \
        fflush(stdout);                                                \
        fprintf(stderr, "CPUOFF set at pc=0x%x (no interrupt sources): stopping\n", ipc); \
        do_exit(R[12] & 0xFF);                                         \
      }                                                                \
    }                                                                  \
  } while (0)

/* Source operand of a format-I instruction */
#define SRC_FETCH(s, BW)                                                   \
  switch (d->smode) {                                                      \
    case S_REG: s = R[d->sreg]; break;                                     \
    case S_IMM: s = d->sx; break;                                          \
    case S_ABS: s = RDB(d->sx, BW); break;                                 \
    case S_IDX: s = RDB((u16)(R[d->sreg] + d->sx), BW); break;             \
    case S_IND: s = RDB(R[d->sreg], BW); break;                            \
    default: {                                                             \
      u16 ia_ = R[d->sreg];                                                \
      R[d->sreg] = ia_ + (((BW) && d->sreg != 1) ? 1 : 2);                 \
      s = RDB(ia_, BW);                                                    \
      break;                                                               \
    }                                                                      \
  }                                                                        \
  if (BW) s &= 0xFF;

#define CASE_F1(OPC, BW)                                                   \
  case F1(OPC, BW): {                                                      \
    u16 s_, dv_ = 0, da_ = 0, r_;                                          \
    SRC_FETCH(s_, BW);                                                     \
    if (d->dmode == D_REG) {                                               \
      dv_ = R[d->dreg];                                                    \
      if (BW) dv_ &= 0xFF;                                                 \
    } else {                                                               \
      da_ = (d->dmode == D_ABS) ? d->dx : (u16)(R[d->dreg] + d->dx);       \
      if ((OPC) != 4) dv_ = RDB(da_, BW);                                  \
    }                                                                      \
    r_ = alu(OPC, BW, s_, dv_);                                            \
    if ((OPC) != 9 && (OPC) != 11) {                                       \
      if (d->dmode == D_REG) WREG(d->dreg, r_);                            \
      else WRB(da_, r_, BW);                                               \
    }                                                                      \
    break;                                                                 \
  }

/* Operand of a format-II instruction: value v, address a, kind k
 * (0 memory, 1 register, 2 constant) */
#define F2_FETCH(v, a, k, BW)                                              \
  switch (d->smode) {                                                      \
    case S_REG: v = R[d->sreg]; k = 1; break;                              \
    case S_IMM: v = d->sx; k = 2; break;                                   \
    case S_ABS: a = d->sx; v = RDB(a, BW); break;                          \
    case S_IDX: a = R[d->sreg] + d->sx; v = RDB(a, BW); break;             \
    case S_IND: a = R[d->sreg]; v = RDB(a, BW); break;                     \
    default:                                                               \
      a = R[d->sreg];                                                      \
      R[d->sreg] = a + (((BW) && d->sreg != 1) ? 1 : 2);                   \
      v = RDB(a, BW);                                                      \
      break;                                                               \
  }                                                                        \
  if (BW) v &= 0xFF;

#define F2_WRITEBACK(r, a, k, BW)        \
  do {                                   \
    if (k == 1) WREG(d->sreg, r);        \
    else if (k == 0) WRB(a, r, BW);      \
  } while (0)

#define CASE_SHIFT(OP3, BW)                                                \
  case F2(OP3, BW): {                                                      \
    u16 v_ = 0, a_ = 0, r_;                                                \
    int k_ = 0;                                                            \
    const int sh_ = (BW) ? 7 : 15;                                         \
    F2_FETCH(v_, a_, k_, BW);                                              \
    if ((OP3) == 0) /* RRC */                                              \
      r_ = (v_ >> 1) | ((R[2] & SR_C) << sh_);                             \
    else /* RRA */                                                         \
      r_ = (v_ >> 1) | (v_ & (1u << sh_));                                 \
    R[2] = (R[2] & ~(SR_C | SR_Z | SR_N | SR_V)) | (v_ & 1) |              \
           (r_ ? 0 : SR_Z) | (((r_ >> sh_) & 1) << 2);                     \
    F2_WRITEBACK(r_, a_, k_, BW);                                          \
    break;                                                                 \
  }

static void RUN_FN(void) {
  uint64_t cyc = g_cycles, nins = g_insns;
  const uint64_t lim = g_limit;
  while (LIKELY(cyc < lim)) {
    const u16 ipc = R[0];
    insn_t *d = &dc[ipc >> 1];
    if (UNLIKELY(d->op == OP_UNDEC)) decode(ipc);
    if (UNLIKELY(d->hook)) do_cio();
#if MODE == 1
    if (prof_on) prof_hist[ipc >> 1] += d->cyc;
#elif MODE == 2
    isr_prestep(ipc, cyc);
#endif
    cyc += d->cyc;
    nins++;
    R[0] = ipc + d->len;
    switch (d->op) {
      CASE_F1(4, 0) CASE_F1(4, 1)
      CASE_F1(5, 0) CASE_F1(5, 1)
      CASE_F1(6, 0) CASE_F1(6, 1)
      CASE_F1(7, 0) CASE_F1(7, 1)
      CASE_F1(8, 0) CASE_F1(8, 1)
      CASE_F1(9, 0) CASE_F1(9, 1)
      CASE_F1(10, 0) CASE_F1(10, 1)
      CASE_F1(11, 0) CASE_F1(11, 1)
      CASE_F1(12, 0) CASE_F1(12, 1)
      CASE_F1(13, 0) CASE_F1(13, 1)
      CASE_F1(14, 0) CASE_F1(14, 1)
      CASE_F1(15, 0) CASE_F1(15, 1)

      case OPJ_BASE + 0: if (!(R[2] & SR_Z)) R[0] = d->sx; break; /* JNE/JNZ */
      case OPJ_BASE + 1: if (R[2] & SR_Z) R[0] = d->sx; break;    /* JEQ/JZ */
      case OPJ_BASE + 2: if (!(R[2] & SR_C)) R[0] = d->sx; break; /* JNC/JLO */
      case OPJ_BASE + 3: if (R[2] & SR_C) R[0] = d->sx; break;    /* JC/JHS */
      case OPJ_BASE + 4: if (R[2] & SR_N) R[0] = d->sx; break;    /* JN */
      case OPJ_BASE + 5: /* JGE: N xor V = 0 */
        if (!(((R[2] >> 2) ^ (R[2] >> 8)) & 1)) R[0] = d->sx;
        break;
      case OPJ_BASE + 6: /* JL: N xor V = 1 */
        if (((R[2] >> 2) ^ (R[2] >> 8)) & 1) R[0] = d->sx;
        break;
      case OPJ_BASE + 7: R[0] = d->sx; break; /* JMP */

      CASE_SHIFT(0, 0) CASE_SHIFT(0, 1) /* RRC */
      CASE_SHIFT(2, 0) CASE_SHIFT(2, 1) /* RRA */

      case F2(1, 0): { /* SWPB */
        u16 v_ = 0, a_ = 0, r_;
        int k_ = 0;
        F2_FETCH(v_, a_, k_, 0);
        r_ = (v_ >> 8) | (v_ << 8);
        F2_WRITEBACK(r_, a_, k_, 0);
        break;
      }
      case F2(3, 0): { /* SXT */
        u16 v_ = 0, a_ = 0, r_;
        int k_ = 0;
        F2_FETCH(v_, a_, k_, 0);
        r_ = (u16)(s16)(s8)(v_ & 0xFF);
        R[2] = (R[2] & ~(SR_C | SR_Z | SR_N | SR_V)) | (r_ ? SR_C : SR_Z) | ((r_ >> 15) << 2);
        F2_WRITEBACK(r_, a_, k_, 0);
        break;
      }
      case F2(4, 0):
      case F2(4, 1): { /* PUSH(.B): SP is decremented first, then the source
                        * is evaluated (so PUSH SP pushes the decremented SP and
                        * X(SP) is relative to the new SP; matches msp430-elf-run
                        * and the documented PUSH SP behaviour). */
        u16 v_ = 0, a_ = 0;
        int k_ = 0;
        const int bw_ = d->op & 1;
        u16 nsp_ = R[1] - 2;
        R[1] = nsp_;
        if (bw_) {
          F2_FETCH(v_, a_, k_, 1);
          WR8(nsp_, v_);
        } else {
          F2_FETCH(v_, a_, k_, 0);
          WR16(nsp_, v_);
        }
        (void)a_;
        (void)k_;
        break;
      }
      case F2(5, 0): { /* CALL: target evaluated with the old SP */
        u16 v_ = 0, a_ = 0;
        int k_ = 0;
        F2_FETCH(v_, a_, k_, 0);
        (void)a_;
        (void)k_;
        if (UNLIKELY((v_ & 0xFFC0) == 0x0180) && opt_sys) {
          SYNC();
          do_syscall(v_ & 0x3F);
          break;
        }
        u16 nsp_ = R[1] - 2;
        R[1] = nsp_;
        WR16(nsp_, R[0]);
        R[0] = v_ & 0xFFFE;
        break;
      }
      case F2(6, 0): { /* RETI */
        u16 sr_ = RD16(R[1]);
        R[1] += 2;
        u16 pc_ = RD16(R[1]);
        R[1] += 2;
        R[0] = pc_ & 0xFFFE;
        WREG(2, sr_);
        break;
      }
      case OP_JMPSELF:
        SYNC();
        do_exit(R[12] & 0xFF);
        break;
      default:
        SYNC();
        fflush(stdout);
        fprintf(stderr, "Illegal instruction 0x%04x at pc=0x%04x\n", rd16raw(ipc), ipc);
        do_exit(125);
    }
  }
  SYNC();
}

#undef CHK_RD
#undef CHK_WR
#undef SYNC
#undef RD16
#undef RD8
#undef RDB
#undef WR16
#undef WR8
#undef WRB
#undef WREG
#undef SRC_FETCH
#undef CASE_F1
#undef F2_FETCH
#undef F2_WRITEBACK
#undef CASE_SHIFT
