/* pic24sim DSP engine (dsPIC30F/33F/33E/33C): accumulators, MAC-class instructions with X/Y
   prefetches and accumulator write-back, LAC/SAC/SFTAC, accumulator add/sub/neg.
   (Included from pic24sim.c.) Modulo and bit-reversed addressing are not modelled. */

void decode_dsp(ins_t *d, uint32_t w) {
  uint32_t hi = w >> 16;
  int A = (w >> 15) & 1;
  d->x = (uint8_t)A;
  if (hi >= 0xC0 && hi <= 0xC7) {
    int mmm = hi & 7, bit14 = (w >> 14) & 1, aa = w & 3;
    d->sm = (w >> 6) & 15; d->sr = (w >> 2) & 15; d->dm = (w >> 12) & 3; d->dr = (w >> 10) & 3; d->wb = (uint8_t)aa;
    if (mmm == 3 || mmm == 7) {
      if (bit14) return;
      d->op = mmm == 3 ? OP_DSPCLR : OP_MOVSAC;
      if (aa == 3) { d->op = OP_ILL; return; }
    } else {
      static const uint8_t m1[8] = {4, 4, 4, 0, 5, 5, 6, 0}, m2[8] = {5, 6, 7, 0, 6, 7, 7, 0};
      d->op = OP_DSPMAC;
      d->k = (m1[mmm] << 4) | m2[mmm];
      if (aa == 3) { d->sub = bit14 ? 3 : 2; d->wb = 2; } else d->sub = bit14 ? 1 : 0;
    }
  } else if (hi >= 0xF0 && hi <= 0xF3) {
    int mm = hi & 3, bit14 = (w >> 14) & 1, lo2 = w & 3;
    d->sm = (w >> 6) & 15; d->sr = (w >> 2) & 15; d->dm = (w >> 12) & 3; d->dr = (w >> 10) & 3;
    d->k = ((4 + mm) << 4) | (4 + mm);
    d->wb = 2;
    if (!bit14) {
      if (lo2 == 0) { d->op = OP_DSPMAC; d->sub = 0; }
      else if (lo2 == 1) { d->op = OP_DSPMAC; d->sub = 2; }
      else return;
    } else {
      if (lo2 == 3) { d->op = OP_ED; d->sub = 0; }
      else if (lo2 == 2) { d->op = OP_ED; d->sub = 1; }
      else return;
    }
  } else if (hi == 0xC8) {
    d->op = OP_SFTAC;
    if (w & 0x40) { d->sub = 0; d->k = sext(w & 0x3F, 6); } else { d->sub = 1; d->sr = w & 15; }
    if (w & 0x7F80) d->op = OP_ILL;
  } else if (hi == 0xC9 || hi == 0xCA) {
    d->op = hi == 0xC9 ? OP_ADDWAC : OP_LAC;
    d->k = sext((w >> 7) & 15, 4);
    d->sm = (w >> 4) & 7; d->sr = w & 15; d->wb = (w >> 11) & 15;
    if (d->sm == 7) { d->op = OP_ILL; return; }
    d->rmask = pmask(d->sm, d->sr, d->wb);
  } else if (hi == 0xCB) {
    int t = (w >> 12) & 7;
    if (w & 0x0FFF) return;
    if (t == 0) { d->op = OP_ADDAC; d->sub = 0; }
    else if (t == 1) { d->op = OP_ADDAC; d->sub = 2; }
    else if (t == 3) { d->op = OP_ADDAC; d->sub = 1; }
  } else if (hi == 0xCC || hi == 0xCD) {
    d->op = OP_SAC; d->sub = hi == 0xCD;
    d->k = sext((w >> 7) & 15, 4);
    d->dm = (w >> 4) & 7; d->dr = w & 15; d->wb = (w >> 11) & 15;
    if (d->dm == 7) { d->op = OP_ILL; return; }
    d->wmask = qmask(d->dm, d->dr);
  }
  /* prefetch registers (stall detection): X pointer W8/W9, Y pointer W10/W11, offset W12 */
  if (d->op == OP_DSPMAC || d->op == OP_DSPCLR || d->op == OP_MOVSAC || d->op == OP_ED) {
    uint16_t rm = 0, wm = 0;
    if (d->sm != 4) { int r = (d->sm & 8) ? 9 : 8; rm |= 1u << r; if ((d->sm & 0xF) == 0xC) rm |= 1u << 12; wm |= 1u << (4 + d->dm); }
    if (d->sr != 4) {
      int r = (d->sr & 8) ? 11 : 10;
      /* MPLAB's simulator never stalls on the Y prefetch pointer */
      if (!mdb_compat) { rm |= 1u << r; if ((d->sr & 0xF) == 0xC) rm |= 1u << 12; }
      if (d->op != OP_ED) wm |= 1u << (4 + d->dr);
    }
    if (d->wb == 0) wm |= 1u << 13;
    if (d->wb == 1) wm |= 1u << 13;
    d->rmask = rm; d->wmask = wm;
  }
}

static void acc_set(int i, int64_t v) {
  int sat_en = (corcon & (i ? CC_SATB : CC_SATA)) != 0;
  int super_ = (corcon & CC_ACCSAT) != 0;
  const int64_t max40 = 0x7FFFFFFFFFLL, min40 = -0x8000000000LL, max32 = 0x7FFFFFFFLL, min32 = -0x80000000LL;
  int sat = 0;
  if (sat_en) {
    int64_t mx = super_ ? max40 : max32, mn = super_ ? min40 : min32;
    if (v > mx) { v = mx; sat = 1; } else if (v < mn) { v = mn; sat = 1; }
  } else {
    if (v > max40 || v < min40) sat = 1;
    v = (int64_t)((uint64_t)v << 24) >> 24;
  }
  acc[i] = v;
  int ov = v > max32 || v < min32;
  uint16_t obit = i ? SR_OB : SR_OA, sbit = i ? SR_SB : SR_SA;
  sr = (uint16_t)((sr & ~obit) | (ov ? obit : 0));
  if (sat) sr |= sbit;
  sr = (uint16_t)((sr & ~(SR_OAB | SR_SAB)) | ((sr & (SR_OA | SR_OB)) ? SR_OAB : 0) | ((sr & (SR_SA | SR_SB)) ? SR_SAB : 0));
}

static int64_t dsp_product(uint16_t a, uint16_t b) {
  int us = (core == CORE_CLASSIC) ? ((corcon >> 12) & 1) : ((corcon >> 12) & 3);
  int64_t p;
  if (us == 1) p = (int64_t)a * b;
  else if (us == 2) p = (int64_t)(int16_t)a * (int64_t)b; /* mixed (dsPIC33E/C) */
  else p = (int64_t)(int16_t)a * (int16_t)b;
  if (!(corcon & CC_IF)) p *= 2;
  return p;
}

/* SAC.R-style rounding and store word */
static uint16_t acc_store_word(int64_t v, int round) {
  if (round) {
    uint32_t lo = (uint32_t)v & 0xFFFF;
    if (corcon & CC_RND) v += 0x8000;
    else if (lo > 0x8000 || (lo == 0x8000 && ((v >> 16) & 1))) v += 0x8000;
  }
  if (corcon & CC_SATDW) {
    if (v > 0x7FFFFFFFLL) return 0x7FFF;
    if (v < -0x80000000LL) return 0x8000;
  }
  return (uint16_t)(v >> 16);
}

static int64_t shift_acc(int64_t v, int n) { /* n > 0: arithmetic right shift; n < 0: left */
  if (n > 0) return v >> n;
  if (n < 0) return v * ((int64_t)1 << (-n));
  return v;
}

/* X/Y prefetch: reads [Wx] (with modification) */
static uint16_t prefetch(int opv, int isx, int *ok) {
  if (opv == 4) { *ok = 0; return 0; }
  int r = isx ? ((opv & 8) ? 9 : 8) : ((opv & 8) ? 11 : 10);
  int m = opv & 7;
  uint32_t a;
  *ok = 1;
  chk_ptr(r);
  if (opv == 0xC) { chk_ptr(12); a = (uint16_t)(W[r] + W[12]); }
  else {
    static const int delta[8] = {0, 2, 4, 6, 0, -6, -4, -2};
    a = W[r];
    if (m) W[r] = (uint16_t)(W[r] + delta[m]);
  }
  return rd16(a);
}

static void dsp_writeback(int other, int aa) {
  if (aa == 2) return;
  uint16_t v = acc_store_word(acc[other], 1);
  if (aa == 0) setw(13, v);
  else { chk_ptr(13); wr16(W[13], v); W[13] = (uint16_t)(W[13] + 2); }
}

#define DSP_CASES                                                                              \
  case OP_DSPMAC: case OP_DSPCLR: case OP_MOVSAC: {                                            \
    int okx, oky; int a = d->x;                                                                \
    int64_t old_other = acc[a ^ 1];                                                            \
    uint16_t px = prefetch(d->sm, 1, &okx), py = prefetch(d->sr, 0, &oky);                     \
    if (op == OP_DSPMAC) {                                                                     \
      int64_t p = dsp_product(W[d->k >> 4], W[d->k & 15]);                                     \
      int64_t v = d->sub == 0 ? acc[a] + p : d->sub == 1 ? acc[a] - p : d->sub == 2 ? p : -p;  \
      acc_set(a, v);                                                                           \
    } else if (op == OP_DSPCLR) {                                                              \
      acc[a] = 0;                                                                              \
      uint16_t obit = a ? SR_OB : SR_OA, sbit = a ? SR_SB : SR_SA;                             \
      sr &= (uint16_t)~(obit | sbit);                                                          \
      sr = (uint16_t)((sr & ~(SR_OAB | SR_SAB)) | ((sr & (SR_OA | SR_OB)) ? SR_OAB : 0) |       \
                      ((sr & (SR_SA | SR_SB)) ? SR_SAB : 0));                                  \
    }                                                                                          \
    { int64_t keep = acc[a ^ 1]; acc[a ^ 1] = old_other; dsp_writeback(a ^ 1, d->wb);          \
      acc[a ^ 1] = keep; }                                                                     \
    if (okx) setw(4 + d->dm, px);                                                              \
    if (oky) setw(4 + d->dr, py);                                                              \
    break;                                                                                     \
  }                                                                                            \
  case OP_ED: {                                                                                \
    int okx, oky; int a = d->x;                                                                \
    uint16_t px = prefetch(d->sm, 1, &okx), py = prefetch(d->sr, 0, &oky);                     \
    int64_t p = dsp_product(W[d->k >> 4], W[d->k & 15]);                                       \
    acc_set(a, d->sub ? acc[a] + p : p);                                                       \
    setw(4 + d->dm, (uint16_t)(px - py));                                                      \
    if (mdb_compat) { /* MPLAB's simulator sets C and DC from the X - Y subtraction */         \
      uint16_t f = (uint16_t)((px >= py ? SR_C : 0) |                                          \
                              ((((px & 0xF) + ((uint16_t)~py & 0xF) + 1) & 0x10) ? SR_DC : 0)); \
      sr = (uint16_t)((sr & ~(SR_C | SR_DC)) | f);                                             \
    }                                                                                          \
    break;                                                                                     \
  }                                                                                            \
  case OP_LAC: case OP_ADDWAC: {                                                               \
    uint16_t s;                                                                                \
    if (d->sm == 0) s = W[d->sr];                                                              \
    else s = rd16(ea_src(d->sm, d->sr, d->wb, 2));                                             \
    int64_t v = shift_acc((int64_t)(int16_t)s * 65536, d->k);                                  \
    acc_set(d->x, op == OP_LAC ? v : acc[d->x] + v);                                           \
    break;                                                                                     \
  }                                                                                            \
  case OP_SAC: {                                                                               \
    uint16_t v = acc_store_word(shift_acc(acc[d->x], d->k), d->sub);                           \
    if (d->dm == 0) setw(d->dr, v);                                                            \
    else wr16(ea_dst(d->dm, d->dr, d->wb, 2), v);                                              \
    break;                                                                                     \
  }                                                                                            \
  case OP_SFTAC: {                                                                             \
    int n = d->sub ? sext(W[d->sr] & 0x3F, 6) : d->k;                                          \
    acc_set(d->x, shift_acc(acc[d->x], n));                                                    \
    break;                                                                                     \
  }                                                                                            \
  case OP_ADDAC: {                                                                             \
    int a = d->x;                                                                              \
    int64_t v = d->sub == 0 ? acc[a] + acc[a ^ 1] : d->sub == 1 ? acc[a] - acc[a ^ 1] : -acc[a]; \
    acc_set(a, v);                                                                             \
    break;                                                                                     \
  }                                                                                            \
  case OP_MULACC: {                                                                            \
    uint32_t a = W[d->wb];                                                                     \
    uint32_t s = (d->sm == 7) ? (uint32_t)d->k : get_src(d->sm, d->sr, 0, 0);                  \
    int64_t r;                                                                                 \
    switch (d->sub) {                                                                          \
      case 0: r = (int64_t)a * s; break;                                                       \
      case 1: r = (int64_t)a * (int16_t)s; break;                                              \
      case 2: r = (int64_t)(int16_t)a * (int64_t)s; break;                                     \
      default: r = (int64_t)(int16_t)a * (int16_t)s; break;                                    \
    }                                                                                          \
    acc_set(d->x, r);                                                                          \
    break;                                                                                     \
  }
