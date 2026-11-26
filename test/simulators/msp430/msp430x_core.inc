/* CPUX (MSP430X) interpreter loop, included three times from msp430x.inc with
 * MODE = 0 (plain), 1 (profiler), 2 (ISR checker) and XRUN_FN = function name.
 * Same conventions as the classic msp430sim_core.inc: an instruction's cycles
 * are added before it executes, so I/O side effects see the count at the end
 * of the instruction.  All registers and addresses are 20 bits wide. */

#if MODE == 2
#define XCHK_RD(a, n) xisr_rd((a), (n), ipc)
#define XCHK_WR(a, n) xisr_wr((a), (n), ipc)
#else
#define XCHK_RD(a, n) ((void)0)
#define XCHK_WR(a, n) ((void)0)
#endif

#define XSYNC()       \
  do {                \
    g_cycles = cyc;   \
    g_insns = nins;   \
  } while (0)

/* P = position (1-based cycle) of the data access inside the instruction,
 * only used by the MPY32 result-timing check (--mpy-check). */
#define XRD8(a, P)                                                        \
  ({                                                                      \
    u32 ra8_ = (a);                                                       \
    XCHK_RD(ra8_, 1);                                                     \
    if (UNLIKELY(ra8_ < xrd_hook_lim)) xrd_hook(ra8_, ipc, cyc - d->cyc + (P)); \
    (u32)mem[ra8_];                                                       \
  })
#define XRD16(a, P)                                                       \
  ({                                                                      \
    u32 ra16_ = (a) & 0xFFFFEu;                                           \
    u16 rv16_;                                                            \
    XCHK_RD(ra16_, 2);                                                    \
    if (UNLIKELY(ra16_ < xrd_hook_lim)) xrd_hook(ra16_, ipc, cyc - d->cyc + (P)); \
    memcpy(&rv16_, mem + ra16_, 2);                                       \
    (u32)rv16_;                                                           \
  })
#define XRD20(a, P)                                                       \
  ({                                                                      \
    u32 ra20_ = (a);                                                      \
    u32 lo20_ = XRD16(ra20_, (P));                                        \
    u32 hi20_ = XRD16((ra20_ + 2) & 0xFFFFFu, (P) + 1);                    \
    lo20_ | ((hi20_ & 0xF) << 16);                                        \
  })
#define XRDS(a, SZ, P) ((SZ) == 0 ? XRD8(a, P) : (SZ) == 1 ? XRD16(a, P) : XRD20(a, P))

#define XWR8(a, v)                                       \
  do {                                                   \
    u32 wa8_ = (a);                                      \
    XCHK_WR(wa8_, 1);                                    \
    mem[wa8_] = (u8)(v);                                 \
    if (UNLIKELY(xwmap[wa8_ >> 1])) {                    \
      XSYNC();                                           \
      xwr_slow(wa8_, 1, ipc);                            \
    }                                                    \
  } while (0)
#define XWR16(a, v)                                      \
  do {                                                   \
    u32 wa16_ = (a) & 0xFFFFEu;                          \
    u16 wv16_ = (u16)(v);                                \
    XCHK_WR(wa16_, 2);                                   \
    memcpy(mem + wa16_, &wv16_, 2);                      \
    if (UNLIKELY(xwmap[wa16_ >> 1])) {                   \
      XSYNC();                                           \
      xwr_slow(wa16_, 0, ipc);                           \
    }                                                    \
  } while (0)
#define XWR20(a, v)                                      \
  do {                                                   \
    u32 wa20_ = (a);                                     \
    u32 wv20_ = (v);                                     \
    XWR16(wa20_, wv20_);                                 \
    XWR16((wa20_ + 2) & 0xFFFFFu, (wv20_ >> 16) & 0xF);  \
  } while (0)
#define XWRS(a, v, SZ)                 \
  do {                                 \
    if ((SZ) == 0) XWR8(a, v);         \
    else if ((SZ) == 1) XWR16(a, v);   \
    else XWR20(a, v);                  \
  } while (0)

/* Register write; v must already be masked to the operand size (this
 * implements "byte write clears 19:8, word write clears 19:16"). */
#define XWREG(r, v)                                                     \
  do {                                                                  \
    int xwr_ = (r);                                                     \
    u32 xwv_ = (v);                                                     \
    if (LIKELY(xwr_ >= 4)) XR[xwr_] = xwv_;                             \
    else if (xwr_ == 0) XR[0] = xwv_ & 0xFFFFEu;                        \
    else if (xwr_ == 1) XR[1] = xwv_ & 0xFFFFEu;                        \
    else if (xwr_ == 2) {                                               \
      XR[2] = xwv_ & 0xFFFF;                                            \
      if (UNLIKELY(XR[2] & SR_CPUOFF)) {                                \
        XSYNC();                                                        \
        fflush(stdout);                                                 \
        fprintf(stderr, "CPUOFF set at pc=0x%x (no interrupt sources): stopping\n", ipc); \
        do_exit(XR[12] & 0xFF);                                         \
      }                                                                 \
    }                                                                   \
  } while (0)

/* Source operand (format I) / single operand (format II) fetch */
#define XSRC(s, SZ)                                                         \
  switch (d->smode) {                                                       \
    case XS_REG: s = XR[d->sreg]; break;                                    \
    case XS_IMM: s = d->sx; break;                                          \
    case XS_ABS: s = XRDS(d->sx, SZ, d->psrc); break;                       \
    case XS_IDX16: s = XRDS(xidx16(XR[d->sreg], d->sx), SZ, d->psrc); break; \
    case XS_IDX20: s = XRDS((XR[d->sreg] + d->sx) & 0xFFFFFu, SZ, d->psrc); break; \
    case XS_IND: s = XRDS(XR[d->sreg], SZ, d->psrc); break;                 \
    default: {                                                              \
      u32 ia_ = XR[d->sreg];                                                \
      XR[d->sreg] = (ia_ + XINC(SZ, d->sreg)) & 0xFFFFFu;                   \
      s = XRDS(ia_, SZ, d->psrc);                                           \
      break;                                                                \
    }                                                                       \
  }                                                                         \
  s &= XMASK(SZ);

#define XDADDR()                                                            \
  (d->dmode == XD_ABS ? d->dx                                               \
   : d->dmode == XD_IDX16 ? xidx16(XR[d->dreg], d->dx)                      \
   : ((XR[d->dreg] + d->dx) & 0xFFFFFu))

#define XCASE_F1(OPC, SZ)                                                   \
  case XF1(OPC, SZ): {                                                      \
    u32 s_, dv_ = 0, da_ = 0, r_;                                           \
    XSRC(s_, SZ);                                                           \
    if (d->dmode == XD_REG) {                                               \
      dv_ = XR[d->dreg] & XMASK(SZ);                                        \
    } else {                                                                \
      da_ = XDADDR();                                                       \
      if ((OPC) != 4) dv_ = XRDS(da_, SZ, d->pdst);                         \
    }                                                                       \
    r_ = xalu(OPC, SZ, s_, dv_);                                            \
    if ((OPC) != 9 && (OPC) != 11) {                                        \
      if (d->dmode == XD_REG) XWREG(d->dreg, r_);                           \
      else XWRS(da_, r_, SZ);                                               \
    }                                                                       \
    break;                                                                  \
  }
#define XCASE_F1_ALL(OPC) XCASE_F1(OPC, 0) XCASE_F1(OPC, 1) XCASE_F1(OPC, 2)

/* Format II operand: value v, address a, kind k (0 memory, 1 register,
 * 2 immediate/constant: no write-back) */
#define XF2_FETCH(v, a, k, SZ)                                              \
  switch (d->smode) {                                                       \
    case XS_REG: v = XR[d->sreg]; k = 1; break;                             \
    case XS_IMM: v = d->sx; k = 2; break;                                   \
    case XS_ABS: a = d->sx; v = XRDS(a, SZ, d->psrc); break;                \
    case XS_IDX16: a = xidx16(XR[d->sreg], d->sx); v = XRDS(a, SZ, d->psrc); break; \
    case XS_IDX20: a = (XR[d->sreg] + d->sx) & 0xFFFFFu; v = XRDS(a, SZ, d->psrc); break; \
    case XS_IND: a = XR[d->sreg]; v = XRDS(a, SZ, d->psrc); break;          \
    default:                                                                \
      a = XR[d->sreg];                                                      \
      XR[d->sreg] = (a + XINC(SZ, d->sreg)) & 0xFFFFFu;                     \
      v = XRDS(a, SZ, d->psrc);                                             \
      break;                                                                \
  }

#define XF2_WB(r, a, k, SZ)              \
  do {                                   \
    if (k == 1) XWREG(d->sreg, r);       \
    else if (k == 0) XWRS(a, r, SZ);     \
  } while (0)

#define XCASE_SHIFT(BASE, ISRRC, SZ)                                        \
  case (BASE) + (SZ): {                                                     \
    u32 v_ = 0, a_ = 0, r_;                                                 \
    int k_ = 0;                                                             \
    const int sh_ = XSH(SZ);                                                \
    XF2_FETCH(v_, a_, k_, SZ);                                              \
    v_ &= XMASK(SZ);                                                        \
    if (ISRRC) r_ = (v_ >> 1) | ((XR[2] & SR_C) << sh_);                    \
    else r_ = (v_ >> 1) | (v_ & (1u << sh_));                               \
    XR[2] = (XR[2] & ~(SR_C | SR_Z | SR_N | SR_V)) | (v_ & 1) | (r_ ? 0 : SR_Z) | \
            (((r_ >> sh_) & 1) << 2);                                       \
    XF2_WB(r_, a_, k_, SZ);                                                 \
    break;                                                                  \
  }

static void XRUN_FN(void) {
  uint64_t cyc = g_cycles, nins = g_insns;
  const uint64_t lim = g_limit;
  while (LIKELY(cyc < lim)) {
    const u32 ipc = XR[0];
    xinsn_t *d = &xdc[ipc >> 1];
    if (UNLIKELY(d->op == XOP_UNDEC)) xdecode(ipc);
    if (UNLIKELY(d->hook)) xdo_cio();
#if MODE == 1
    if (prof_on) prof_hist[ipc >> 1] += d->cyc;
#elif MODE == 2
    xisr_prestep(ipc, cyc);
#endif
    cyc += d->cyc;
    nins++;
    XR[0] = (ipc + d->len) & 0xFFFFFu;
    switch (d->op) {
      XCASE_F1_ALL(4) XCASE_F1_ALL(5) XCASE_F1_ALL(6) XCASE_F1_ALL(7)
      XCASE_F1_ALL(8) XCASE_F1_ALL(9) XCASE_F1_ALL(10) XCASE_F1_ALL(11)
      XCASE_F1_ALL(12) XCASE_F1_ALL(13) XCASE_F1_ALL(14) XCASE_F1_ALL(15)

      case XOP_J + 0: if (!(XR[2] & SR_Z)) XR[0] = d->sx; break; /* JNE */
      case XOP_J + 1: if (XR[2] & SR_Z) XR[0] = d->sx; break;    /* JEQ */
      case XOP_J + 2: if (!(XR[2] & SR_C)) XR[0] = d->sx; break; /* JNC */
      case XOP_J + 3: if (XR[2] & SR_C) XR[0] = d->sx; break;    /* JC */
      case XOP_J + 4: if (XR[2] & SR_N) XR[0] = d->sx; break;    /* JN */
      case XOP_J + 5: if (!(((XR[2] >> 2) ^ (XR[2] >> 8)) & 1)) XR[0] = d->sx; break; /* JGE */
      case XOP_J + 6: if (((XR[2] >> 2) ^ (XR[2] >> 8)) & 1) XR[0] = d->sx; break;    /* JL */
      case XOP_J + 7: XR[0] = d->sx; break; /* JMP */

      XCASE_SHIFT(XOP_RRC, 1, 0) XCASE_SHIFT(XOP_RRC, 1, 1) XCASE_SHIFT(XOP_RRC, 1, 2)
      XCASE_SHIFT(XOP_RRA, 0, 0) XCASE_SHIFT(XOP_RRA, 0, 1) XCASE_SHIFT(XOP_RRA, 0, 2)

      case XOP_SWPB + 1: { /* SWPB(X).W: register write clears 19:16 */
        u32 v_ = 0, a_ = 0, r_;
        int k_ = 0;
        XF2_FETCH(v_, a_, k_, 1);
        r_ = ((v_ >> 8) & 0xFF) | ((v_ & 0xFF) << 8);
        XF2_WB(r_, a_, k_, 1);
        break;
      }
      case XOP_SWPB + 2: { /* SWPBX.A: bits 19:16 unchanged */
        u32 v_ = 0, a_ = 0, r_;
        int k_ = 0;
        XF2_FETCH(v_, a_, k_, 2);
        r_ = (v_ & 0xF0000u) | ((v_ >> 8) & 0xFF) | ((v_ & 0xFF) << 8);
        XF2_WB(r_, a_, k_, 2);
        break;
      }
      case XOP_SXT + 1:
      case XOP_SXT + 2: { /* SXT / SXTX.W / SXTX.A */
        u32 v_ = 0, a_ = 0, r_;
        int k_ = 0;
        const int sz_ = d->op - XOP_SXT;
        if (sz_ == 1) { XF2_FETCH(v_, a_, k_, 1); }
        else { XF2_FETCH(v_, a_, k_, 2); }
        r_ = (u32)(int32_t)(s8)(v_ & 0xFF) & 0xFFFFFu; /* 20-bit sign extension */
        XR[2] = (XR[2] & ~(SR_C | SR_Z | SR_N | SR_V)) | ((r_ & 0xFF) ? SR_C : SR_Z) |
                (((r_ >> 7) & 1) << 2);
        if (k_ == 1) XWREG(d->sreg, r_);        /* register: bits 19:8 = sign */
        else if (k_ == 0) {
          if (sz_ == 1) XWR16(a_, r_);           /* memory .W: 16 bits */
          else XWR20(a_, r_);                    /* memory .A: 20 bits, 31:20 = 0 */
        }
        break;
      }
      case XOP_PUSH + 0:
      case XOP_PUSH + 1:
      case XOP_PUSH + 2: { /* PUSH(X): SP decremented first, then the operand is
                            * evaluated (same choice as the classic core) */
        u32 v_ = 0, a_ = 0;
        int k_ = 0;
        const int sz_ = d->op - XOP_PUSH;
        u32 nsp_ = (XR[1] - (sz_ == 2 ? 4 : 2)) & 0xFFFFFu;
        XR[1] = nsp_;
        if (sz_ == 0) { XF2_FETCH(v_, a_, k_, 0); XWR8(nsp_, v_); }
        else if (sz_ == 1) { XF2_FETCH(v_, a_, k_, 1); XWR16(nsp_, v_); }
        else { XF2_FETCH(v_, a_, k_, 2); XWR20(nsp_, v_ & 0xFFFFFu); }
        (void)a_;
        (void)k_;
        break;
      }
      case XOP_CALL: { /* MSP430 CALL: 16-bit target, pushes PC.15:0, clears PC.19:16 */
        u32 v_ = 0, a_ = 0;
        int k_ = 0;
        XF2_FETCH(v_, a_, k_, 1);
        v_ &= 0xFFFF;
        (void)a_;
        (void)k_;
        if (UNLIKELY((v_ & 0xFFC0) == 0x0180) && opt_sys) {
          XSYNC();
          xdo_syscall(v_ & 0x3F);
          break;
        }
        u32 nsp_ = (XR[1] - 2) & 0xFFFFFu;
        XR[1] = nsp_;
        XWR16(nsp_, XR[0] & 0xFFFF);
        XR[0] = v_ & 0xFFFE;
        break;
      }
      case XOP_CALLA: { /* target evaluated with the old SP */
        u32 v_ = 0, a_ = 0;
        int k_ = 0;
        XF2_FETCH(v_, a_, k_, 2);
        v_ &= 0xFFFFFu;
        (void)a_;
        (void)k_;
        if (UNLIKELY((v_ & 0xFFFC0u) == 0x0180) && opt_sys) {
          XSYNC();
          xdo_syscall(v_ & 0x3F);
          break;
        }
        /* SP is updated before each store (matters for the ISR checker) */
        u32 nsp_ = (XR[1] - 2) & 0xFFFFFu;
        XR[1] = nsp_;
        XWR16(nsp_, (XR[0] >> 16) & 0xF);
        nsp_ = (nsp_ - 2) & 0xFFFFFu;
        XR[1] = nsp_;
        XWR16(nsp_, XR[0] & 0xFFFF);
        XR[0] = v_ & 0xFFFFEu;
        break;
      }
      case XOP_RETI: { /* SR.11:0 and PC.19:16 from the first word, PC.15:0 second */
        u32 w_ = XRD16(XR[1], 2);
        XR[1] = (XR[1] + 2) & 0xFFFFFu;
        u32 pcl_ = XRD16(XR[1], 3);
        XR[1] = (XR[1] + 2) & 0xFFFFFu;
        XR[0] = (((w_ >> 12) & 0xF) << 16 | pcl_) & 0xFFFFEu;
        XWREG(2, w_ & 0x0FFF);
        break;
      }
      case XOP_PUSHM: { /* sx = n, sreg = highest register, sz = 1 (.W) or 2 (.A).
                         * Registers pushed: Rdst, Rdst-1, ..., Rdst-n+1; the
                         * value of SP itself (if in the list) is the value
                         * before the instruction. */
        u32 sp_ = XR[1], sp0_ = XR[1];
        for (unsigned i_ = 0; i_ < d->sx; i_++) {
          int r_ = (d->sreg - i_) & 15;
          u32 v_ = (r_ == 1) ? sp0_ : XR[r_];
          if (d->sz == 2) {
            sp_ = (sp_ - 2) & 0xFFFFFu;
            XR[1] = sp_;
            XWR16(sp_, (v_ >> 16) & 0xF);
            sp_ = (sp_ - 2) & 0xFFFFFu;
            XR[1] = sp_;
            XWR16(sp_, v_ & 0xFFFF);
          } else {
            sp_ = (sp_ - 2) & 0xFFFFFu;
            XR[1] = sp_;
            XWR16(sp_, v_ & 0xFFFF);
          }
        }
        XR[1] = sp_;
        break;
      }
      case XOP_POPM: { /* sreg = lowest register (Rdst-n+1); pops into
                        * Rlow .. Rlow+n-1.  A popped SP value is discarded. */
        u32 sp_ = XR[1];
        for (unsigned i_ = 0; i_ < d->sx; i_++) {
          int r_ = (d->sreg + i_) & 15;
          u32 v_;
          if (d->sz == 2) {
            v_ = XRD16(sp_, 2 + 2 * i_);
            v_ |= (XRD16((sp_ + 2) & 0xFFFFFu, 3 + 2 * i_) & 0xF) << 16;
            sp_ = (sp_ + 4) & 0xFFFFFu;
          } else {
            v_ = XRD16(sp_, 2 + i_);
            sp_ = (sp_ + 2) & 0xFFFFFu;
          }
          if (r_ != 1) XWREG(r_, v_);
        }
        XR[1] = sp_;
        break;
      }
      case XOP_RRM: { /* RRCM/RRAM/RLAM/RRUM: aux = op (0..3), sx = n (1..4) */
        const u32 mask_ = XMASKV(d->sz);
        const int sh_ = XSHV(d->sz);
        u32 v_ = XR[d->dreg] & mask_, c_ = XR[2] & SR_C;
        for (unsigned i_ = 0; i_ < d->sx; i_++) {
          switch (d->aux) {
            case 0: { u32 nc_ = v_ & 1; v_ = (v_ >> 1) | (c_ << sh_); c_ = nc_; break; } /* RRCM */
            case 1: c_ = v_ & 1; v_ = (v_ >> 1) | (v_ & (1u << sh_)); break;              /* RRAM */
            case 2: c_ = (v_ >> sh_) & 1; v_ = (v_ << 1) & mask_; break;                  /* RLAM */
            default: c_ = v_ & 1; v_ >>= 1; break;                                         /* RRUM */
          }
        }
        /* V: reset (RRxM); RLAM: "undefined" in SLAU208, the simulator resets it */
        XR[2] = (XR[2] & ~(SR_C | SR_Z | SR_N | SR_V)) | c_ | (v_ ? 0 : SR_Z) | (((v_ >> sh_) & 1) << 2);
        XWREG(d->dreg, v_);
        break;
      }
      case XOP_F1RPT: /* register-mode format I with repetition / ZC */
      case XOP_F2RPT: { /* register-mode RRCX/RRAX/SWPBX/SXTX with repetition / ZC */
        unsigned n_ = (d->rpt & 0x80) ? (XR[d->rpt & 15] & 15) + 1 : (unsigned)(d->rpt & 15) + 1;
        cyc += n_ - 1; /* repeated instructions: n + 1 cycles (base 2) */
#if MODE == 1
        if (prof_on) prof_hist[ipc >> 1] += n_ - 1;
#endif
        XSYNC();
        for (unsigned i_ = 0; i_ < n_; i_++) {
          u32 save_c_ = XR[2] & SR_C;
          if (d->zc) XR[2] &= ~SR_C;
          if (d->op == XOP_F1RPT) {
            int keepc_ = xf1_exec_reg(d->aux, d->sz, d->sreg, d->dreg, ipc);
            if (keepc_ && d->zc) XR[2] = (XR[2] & ~SR_C) | save_c_;
          } else {
            xf2_exec_reg(d->aux, d->sz, d->sreg, ipc);
          }
        }
        break;
      }
      case XOP_JMPSELF:
        XSYNC();
        do_exit(XR[12] & 0xFF);
        break;
      default:
        XSYNC();
        fflush(stdout);
        fprintf(stderr, "Illegal instruction 0x%04x 0x%04x at pc=0x%05x%s\n", xrd16raw(ipc),
                xrd16raw((ipc + 2) & 0xFFFFFu), ipc, d->op == XOP_ILL ? "" : " (unsupported)");
        do_exit(125);
    }
  }
  XSYNC();
}

#undef XCHK_RD
#undef XCHK_WR
#undef XSYNC
#undef XRD8
#undef XRD16
#undef XRD20
#undef XRDS
#undef XWR8
#undef XWR16
#undef XWR20
#undef XWRS
#undef XWREG
#undef XSRC
#undef XDADDR
#undef XCASE_F1
#undef XCASE_F1_ALL
#undef XF2_FETCH
#undef XF2_WB
#undef XCASE_SHIFT
