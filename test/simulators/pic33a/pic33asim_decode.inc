/* pic33asim_decode.inc: instruction decoder for pic33asim (dsPIC33A, cpu_p33a_isa_v1).
 *
 * 32-bit (and 2-word 64-bit) instructions are matched against the encoding patterns of the
 * dsPIC33A Programmer's Reference Manual (DS70005540C, chapter 4; pic33asim_pats.inc is generated
 * from it by gen_pats.py).  Patterns are written MSb first with the PRM's field letters ('.' =
 * unused bit, '0'/'1' fixed, 'S' = the 32-bit size bit).  The fields of the matched pattern are
 * extracted generically (bits of a letter concatenated in order of appearance) and converted into
 * an ins_t by decode32().  16-bit instructions are decoded by decode16().
 */

typedef struct { const char *pat; uint16_t kind; uint16_t sub; uint64_t mask, val; int n, nfix; } pat_t;

enum {
  K_ALU3, K_ALUL7, K_ALUL16, K_ALUF,
  K_UN_W, K_UN_F, K_CLRF, K_SETMF, K_CP0F, K_TSTF,
  K_SHL5, K_SHWB, K_SHM5, K_SHMWB,
  K_CPWW, K_CPL13, K_CPL16, K_CPFW,
  K_BITW, K_BITF, K_BSW, K_BTSTWB,
  K_BFEXTW, K_BFINSW, K_BFEXTF, K_BFINSF, K_BFINSL,
  K_MOVWW, K_MOVFW, K_MOVBFW, K_MOVWF, K_MOVBWF, K_MOVLOS, K_MOVLOD, K_MOVL32, K_MOVL24, K_MOVS,
  K_MOVXF, K_MOVR, K_EXCH, K_MOVIF, K_SWAP, K_SE, K_ZE,
  K_MULWW, K_MULL8, K_MULF, K_MULACCW, K_MULACCL,
  K_DIV, K_DIVL,
  K_BRACC, K_BRA, K_BRAW, K_RCALL, K_RCALLW, K_CALL, K_CALLW, K_GOTO, K_GOTOW, K_RETLW,
  K_REPEATL, K_REPEATW, K_DTB, K_LNK16, K_PUSHF, K_POPF,
  K_NOPR, K_BREAK, K_RESET, K_BOOTSWP, K_DISICTL, K_CTXTSWPW,
  K_FF1L, K_FF1R, K_FBCL,
  K_FLIM, K_FLIMV, K_MINW, K_MAXW,
  K_LAC, K_LLAC, K_LUAC, K_ADDACW, K_SUBACW, K_SAC, K_SACR, K_SLAC, K_SUAC, K_SACRW,
  K_SFTACW, K_SFTACL, K_NORM, K_MINACCV, K_MAXACCV,
  K_MAC, K_SQR, K_ED, K_FPUCTL, K_FMOV,
};

enum { A_ADD, A_ADDC, A_SUB, A_SUBB, A_AND, A_IOR, A_SUBR, A_SUBBR, A_XOR, A_AND1 };
enum { U_ASR, U_LSR, U_SL, U_RLC, U_RLNC, U_RRC, U_RRNC, U_COM, U_NEG, U_INC, U_INC2, U_DEC, U_DEC2 };
enum { B_CLR, B_SET, B_TG, B_TST, B_TSTS };
enum { CC_C, CC_GE, CC_GT, CC_GTU, CC_LE, CC_LEU, CC_LT, CC_NC, CC_NN, CC_NOV, CC_NZ, CC_OA, CC_OB,
       CC_OV, CC_SA, CC_SB, CC_Z, CC_N, CC_AL };

#include "pic33asim_pats.inc"

static int npats;
static void compile_pats(void) {
  for (pat_t *p = pats32; p->pat; p++, npats++) {
    int n = (int)strlen(p->pat);
    if (n != 32 && n != 64) { fprintf(stderr, "internal: bad pattern %s\n", p->pat); exit(1); }
    uint64_t mask = 0, val = 0; int nfix = 0;
    for (int i = 0; i < n; i++) {
      int bit = n - 1 - i; char c = p->pat[i];
      if (c == '0' || c == '1' || c == 'S') { mask |= 1ULL << bit; if (c != '0') val |= 1ULL << bit; nfix++; }
    }
    p->mask = mask; p->val = val; p->n = n; p->nfix = nfix;
  }
}

/* fields: bits of each letter, in order of appearance (first = MSb) */
typedef struct { uint32_t v[128]; } fields_t;
static void get_fields(const pat_t *p, uint64_t w, fields_t *f) {
  memset(f, 0, sizeof *f);
  for (int i = 0; i < p->n; i++) {
    char c = p->pat[i];
    if (c == '0' || c == '1' || c == 'S' || c == '.') continue;
    int bit = p->n - 1 - i;
    f->v[(unsigned char)c] = (f->v[(unsigned char)c] << 1) | (uint32_t)((w >> bit) & 1);
  }
}

/* find the most specific matching pattern (32-bit word w, or 64-bit w64 if two words available) */
static const pat_t *find_pat(uint32_t w, uint64_t w64, int have64) {
  const pat_t *best = NULL;
  for (int i = 0; i < npats; i++) {
    const pat_t *p = &pats32[i];
    if (p->n == 32) { if ((w & p->mask) != p->val) continue; }
    else { if (!have64 || (w64 & p->mask) != p->val) continue; }
    if (!best || p->nfix + (p->n == 64 ? 100 : 0) > best->nfix + (best->n == 64 ? 100 : 0)) best = p;
  }
  return best;
}

static inline int sext32(uint32_t v, int bits) { return (int)(v << (32 - bits)) >> (32 - bits); }

/* operand size from the L and B bits: .w (0,0), .l (1,0), .bz (0,1), .b (1,1) */
static int size_lb(int L, int B) { return B ? (L ? SZ_B : SZ_BZ) : (L ? SZ_L : SZ_W); }

/* source/destination pointer masks for RAW stall detection */
static uint16_t ea_ptr_mask(int mode, int reg, int wb) {
  if (mode == M_DIR || mode == M_SR) return 0;
  uint16_t m = (uint16_t)(1u << reg);
  if (mode == M_OFF) m |= (uint16_t)(1u << wb);
  return m;
}
/* registers modified by an EA calculation (pre/post inc/dec) */
static uint16_t ea_mod_mask(int mode, int reg) {
  return (mode >= M_POSTDEC && mode <= M_PREINC) ? (uint16_t)(1u << reg) : 0;
}

static void set_src(ins_t *d, int mode, int reg, int wb) {
  d->sm = (uint8_t)mode; d->sr = (uint8_t)reg; d->swb = (uint8_t)wb;
  d->rmask |= ea_ptr_mask(mode, reg, wb);
  d->smod |= ea_mod_mask(mode, reg);
}
static void set_dst(ins_t *d, int mode, int reg, int wb) {
  d->dm = (uint8_t)mode; d->dr = (uint8_t)reg; d->dwb = (uint8_t)wb;
  if (mode == M_DIR) d->wmask |= (uint16_t)(1u << reg);
  d->wmask |= ea_mod_mask(mode, reg);
  d->dptr |= ea_ptr_mask(mode, reg, wb);
}

static void decode32(ins_t *d, uint32_t addr, uint32_t w, uint64_t w64, int have64) {
  const pat_t *p = find_pat(w, w64, have64);
  d->len = 4;
  if (!p) { d->op = OP_ILL; return; }
  fields_t F; get_fields(p, p->n == 64 ? w64 : w, &F);
#define FV(c) (F.v[(unsigned char)(c)])
  if (p->n == 64) d->len = 8;
  d->cyc = 1;
  uint32_t L = FV('L'), B = FV('B');
  int sub = p->sub;
  d->kind = (uint8_t)p->kind;
  switch (p->kind) {
    case K_ALU3:
      d->op = OP_ALU; d->sub = (uint8_t)sub; d->sz = (uint8_t)size_lb(L, B);
      d->wbr = (uint8_t)FV('w');
      set_src(d, FV('p'), FV('s'), FV('w')); set_dst(d, FV('q'), FV('d'), FV('w'));
      break;
    case K_ALUL7:
      /* lit7 = k (bit 2, the MSb) : kkkkkk (bits 9..4) */
      d->op = OP_ALUL7; d->sub = (uint8_t)sub; d->sz = (uint8_t)size_lb(L, B);
      d->k = (int32_t)(((FV('k') & 1) << 6) | (FV('k') >> 1));
      set_src(d, FV('p'), FV('s'), 0); set_dst(d, FV('q'), FV('d'), 0);
      break;
    case K_ALUL16:
      d->op = OP_ALUL16; d->sub = (uint8_t)sub; d->sz = (uint8_t)size_lb(L, B); d->k = (int32_t)FV('k');
      d->dr = (uint8_t)FV('s'); d->x = (uint8_t)FV('T'); /* T: SR target */
      if (!d->x) d->wmask = (uint16_t)(1u << d->dr);
      break;
    case K_ALUF:
      d->op = OP_ALUF; d->sub = (uint8_t)sub; d->sz = (uint8_t)size_lb(L, B); d->addr = FV('f');
      d->sr = (uint8_t)FV('s'); d->x = (uint8_t)FV('D');
      if (!d->x) d->wmask = (uint16_t)(1u << d->sr);
      break;
    case K_UN_W:
      d->op = OP_UNW; d->sub = (uint8_t)sub; d->sz = (uint8_t)size_lb(L, B);
      set_src(d, FV('p'), FV('s'), 0); set_dst(d, FV('q'), FV('d'), 0);
      break;
    case K_UN_F:
      d->op = OP_UNF; d->sub = (uint8_t)sub; d->sz = (uint8_t)size_lb(L, B); d->addr = FV('f');
      d->dr = (uint8_t)FV('d'); d->x = (uint8_t)FV('D');
      if (!d->x) d->wmask = (uint16_t)(1u << d->dr);
      break;
    case K_TSTF:
      d->op = OP_TSTF; d->sz = (uint8_t)size_lb(L, B); d->addr = FV('f');
      d->dr = (uint8_t)FV('d'); d->x = (uint8_t)FV('D');
      if (!d->x) d->wmask = (uint16_t)(1u << d->dr);
      break;
    case K_CLRF: case K_SETMF:
      d->op = OP_SETF; d->sub = p->kind == K_SETMF; d->sz = (uint8_t)size_lb(L, B); d->addr = FV('f');
      break;
    case K_CP0F:
      d->op = OP_CP0F; d->sz = (uint8_t)size_lb(L, B); d->addr = FV('f');
      break;
    case K_SHL5:
      d->op = OP_SHL; d->sub = (uint8_t)sub; d->sz = FV('L') ? SZ_L : SZ_W; d->k = (int32_t)FV('k'); d->x = 1;
      set_src(d, FV('p'), FV('s'), 0); set_dst(d, FV('q'), FV('d'), 0);
      break;
    case K_SHWB:
      d->op = OP_SHL; d->sub = (uint8_t)sub; d->sz = (uint8_t)size_lb(L, B); d->wbr = (uint8_t)FV('w'); d->x = 0;
      set_src(d, FV('p'), FV('s'), 0); set_dst(d, FV('q'), FV('d'), 0);
      break;
    case K_SHM5: case K_SHMWB:
      d->op = OP_SHM; d->sub = (uint8_t)sub; d->sz = SZ_L; d->cyc = 2;
      if (p->kind == K_SHM5) { d->x = 1; d->k = (int32_t)FV('k'); } else { d->x = 0; d->wbr = (uint8_t)FV('w'); }
      set_src(d, FV('p'), FV('s'), 0); set_dst(d, M_DIR, FV('d'), 0);
      d->wmask |= (uint16_t)(1u << ((FV('d') + (sub == U_SL ? 1 : 15)) & 15));
      break;
    case K_CPWW:
      d->op = OP_CP; d->sub = (uint8_t)sub; d->sz = (uint8_t)size_lb(L, B); d->wbr = (uint8_t)FV('w'); d->x = 0;
      set_src(d, FV('p'), FV('s'), 0);
      break;
    case K_CPL13: {
      /* lit13[12:0] = opcode[12:4], opcode[23:20] */
      uint32_t lit = (((w >> 4) & 0x1FF) << 4) | ((w >> 20) & 15);
      d->op = OP_CP; d->sub = (uint8_t)sub; d->sz = (uint8_t)size_lb(L, B); d->k = (int32_t)lit; d->x = 2;
      set_src(d, FV('p'), FV('s'), 0);
      break;
    }
    case K_CPL16:
      d->op = OP_CP; d->sub = (uint8_t)sub; d->sz = (uint8_t)size_lb(L, B); d->k = (int32_t)FV('k'); d->x = 3;
      d->wbr = (uint8_t)FV('w');
      break;
    case K_CPFW:
      d->op = OP_CPF; d->sub = (uint8_t)sub; d->sz = (uint8_t)size_lb(L, B); d->addr = FV('f');
      d->sr = (uint8_t)FV('s');
      break;
    case K_BITW:
      d->op = OP_BITW; d->sub = (uint8_t)sub; d->sz = (uint8_t)size_lb(L, B); d->k = (int32_t)FV('b');
      d->x = (uint8_t)FV('G');
      set_src(d, FV('p'), FV('s'), 0);
      if (sub != B_TST) set_dst(d, FV('p'), FV('s'), 0);
      break;
    case K_BITF:
      d->op = OP_BITF; d->sub = (uint8_t)sub; d->sz = SZ_B; d->addr = FV('f'); d->k = (int32_t)FV('b');
      break;
    case K_BSW:
      d->op = OP_BSW; d->sz = (uint8_t)size_lb(L, B); d->wbr = (uint8_t)FV('w'); d->x = (uint8_t)FV('G');
      set_src(d, FV('p'), FV('s'), 0); set_dst(d, FV('p'), FV('s'), 0);
      break;
    case K_BTSTWB:
      d->op = OP_BTSTWB; d->sz = (uint8_t)size_lb(L, B); d->wbr = (uint8_t)FV('w'); d->x = (uint8_t)FV('G');
      set_src(d, FV('p'), FV('s'), 0);
      break;
    case K_BFEXTW: case K_BFINSW:
      d->op = p->kind == K_BFEXTW ? OP_BFEXT : OP_BFINS; d->sz = FV('L') ? SZ_L : SZ_W;
      d->k = (int32_t)FV('c'); d->k2 = (int32_t)FV('m'); d->wbr = (uint8_t)FV('w');
      set_src(d, FV('p'), FV('s'), 0);
      if (p->kind == K_BFEXTW) d->wmask |= (uint16_t)(1u << FV('w'));
      else set_dst(d, FV('p'), FV('s'), 0);
      break;
    case K_BFEXTF: case K_BFINSF:
      d->op = p->kind == K_BFEXTF ? OP_BFEXTF : OP_BFINSF; d->sz = FV('L') ? SZ_L : SZ_W; d->cyc = 2;
      d->k = (int32_t)FV('c'); d->k2 = (int32_t)FV('m'); d->wbr = (uint8_t)FV('w'); d->addr = FV('f');
      if (p->kind == K_BFEXTF) d->wmask |= (uint16_t)(1u << FV('w'));
      break;
    case K_BFINSL:
      d->op = OP_BFINSL; d->sz = FV('L') ? SZ_L : SZ_W; d->cyc = 2;
      d->k = (int32_t)FV('c'); d->k2 = (int32_t)FV('m'); d->addr = FV('k');
      set_src(d, FV('p'), FV('s'), 0); set_dst(d, FV('p'), FV('s'), 0);
      break;
    case K_MOVWW:
      d->op = OP_MOV; d->sz = (uint8_t)size_lb(L, B);
      set_src(d, FV('p'), FV('s'), FV('w')); set_dst(d, FV('q'), FV('d'), FV('w'));
      break;
    case K_MOVFW:  /* word address: f<<1 */
      d->op = OP_MOVFW; d->sz = L ? SZ_L : SZ_W; d->addr = FV('f') << 1; d->dr = (uint8_t)FV('d');
      d->wmask = (uint16_t)(1u << d->dr);
      break;
    case K_MOVBFW:
      d->op = OP_MOVFW; d->sz = SZ_BZ; d->addr = FV('f'); d->dr = (uint8_t)FV('d');
      d->wmask = (uint16_t)(1u << d->dr);
      break;
    case K_MOVWF:
      d->op = OP_MOVWF; d->sz = L ? SZ_L : SZ_W; d->addr = FV('f') << 1; d->sr = (uint8_t)FV('s');
      break;
    case K_MOVBWF:
      d->op = OP_MOVWF; d->sz = SZ_B; d->addr = FV('f'); d->sr = (uint8_t)FV('s');
      break;
    case K_MOVLOS: case K_MOVLOD: {
      int sz = size_lb(L, B);
      int off = sext32(FV('k'), 12) * size_bytes[sz];
      d->sz = (uint8_t)sz; d->k = off;
      if (p->kind == K_MOVLOS) {
        d->op = OP_MOVLOS; d->sr = (uint8_t)FV('s'); d->dr = (uint8_t)FV('d');
        d->rmask = (uint16_t)(1u << d->sr); d->wmask = (uint16_t)(1u << d->dr);
      } else {
        d->op = OP_MOVLOD; d->sr = (uint8_t)FV('s'); d->dr = (uint8_t)FV('d');
        d->dptr = (uint16_t)(1u << d->dr);
      }
      break;
    }
    case K_MOVL32: {
      /* lit32[31:0] = Word2[18:13], Word2[9:4], Word1[23:4] */
      uint32_t w1 = (uint32_t)(w64 >> 32), w2 = (uint32_t)w64;
      uint32_t lit = (((w2 >> 13) & 0x3F) << 26) | (((w2 >> 4) & 0x3F) << 20) | ((w1 >> 4) & 0xFFFFF);
      d->op = OP_MOVL; d->sz = SZ_L; d->k = (int32_t)lit; d->cyc = 2;
      set_dst(d, FV('q'), FV('d'), 0);
      break;
    }
    case K_MOVL24:
      d->op = OP_MOVL; d->sz = SZ_L; d->k = (int32_t)FV('k');
      set_dst(d, M_DIR, FV('d'), 0);
      break;
    case K_MOVS:
      d->op = OP_MOVS; d->sz = (uint8_t)size_lb(L, B); d->k = sext32(FV('k'), 16);
      set_dst(d, FV('q'), FV('d'), 0);
      break;
    case K_MOVXF: {
      /* file address: word1 bits 23..4 = f[19:0]; word2 'fff' (18..16) + 'fffffffff' (12..4)
         = f[31:20]  (PRM: file[31:0] = Word1[18:13], Word2[9:4], Word1[23:4]; to be verified) */
      uint32_t w1 = (uint32_t)(w64 >> 32), w2 = (uint32_t)w64;
      uint32_t lo = (w1 >> 4) & 0xFFFFF, mid = (w2 >> 4) & 0x1FF, hi = (w2 >> 16) & 7;
      d->addr = lo | (mid << 20) | (hi << 29);
      d->op = OP_MOVXF; d->sz = (uint8_t)size_lb(L, B); d->cyc = 2;
      set_src(d, FV('p'), FV('s'), 0);
      break;
    }
    case K_MOVR:
      d->op = OP_MOVR; d->sz = L ? SZ_L : SZ_W;
      set_src(d, FV('p'), FV('s'), 0); set_dst(d, FV('q'), FV('d'), 0);
      break;
    case K_EXCH:
      d->op = OP_EXCH; d->sr = (uint8_t)FV('s'); d->dr = (uint8_t)FV('d'); d->cyc = 2;
      d->wmask = (uint16_t)((1u << d->sr) | (1u << d->dr));
      break;
    case K_MOVIF:
      d->op = OP_MOVIF; d->sz = (uint8_t)size_lb(L, B); d->sub = (uint8_t)FV('r');
      d->wbr = (uint8_t)FV('w'); d->sr = (uint8_t)FV('s');
      set_dst(d, FV('q'), FV('d'), 0);
      break;
    case K_SWAP:
      d->op = OP_SWAP; d->sz = (uint8_t)size_lb(L, B); d->dr = (uint8_t)FV('s');
      d->wmask = (uint16_t)(1u << d->dr);
      break;
    case K_SE: case K_ZE:
      d->op = p->kind == K_SE ? OP_SE : OP_ZE; d->sz = FV('B') ? SZ_B : SZ_W;
      set_src(d, FV('p'), FV('s'), FV('w')); d->dr = (uint8_t)FV('d'); d->dm = M_DIR;
      d->wmask |= (uint16_t)(1u << d->dr);
      break;
    case K_MULWW:  /* sub: 0 SS, 1 US, 2 SU, 3 UU (signedness of Wb, Ws) */
      d->op = OP_MUL; d->sub = (uint8_t)sub; d->sz = L ? SZ_L : SZ_W; d->x = (uint8_t)FV('E');
      d->wbr = (uint8_t)FV('w'); set_src(d, FV('p'), FV('s'), 0); d->dr = (uint8_t)FV('d');
      d->wmask |= (uint16_t)(1u << d->dr); if (d->x) d->wmask |= (uint16_t)(1u << ((d->dr + 1) & 15));
      break;
    case K_MULL8:  /* sub 0: slit8 ; sub 1: lit8 ; V: Ws signed */
      d->op = OP_MULL; d->sz = L ? SZ_L : SZ_W; d->x = (uint8_t)FV('E');
      d->sub = (uint8_t)((FV('V') ? 0 : 1) | (sub == 0 ? 0 : 2)); /* bit0: Ws unsigned, bit1: lit unsigned */
      d->k = sub == 0 ? sext32(FV('k'), 8) : (int32_t)FV('k');
      set_src(d, FV('p'), FV('s'), 0); d->dr = (uint8_t)FV('d');
      d->wmask |= (uint16_t)(1u << d->dr); if (d->x) d->wmask |= (uint16_t)(1u << ((d->dr + 1) & 15));
      break;
    case K_MULF:
      d->op = OP_MULF; d->sz = (uint8_t)size_lb(L, B); d->addr = FV('f'); d->sr = (uint8_t)FV('s');
      d->wmask = 1u << 2;
      break;
    case K_MULACCW:  /* sub: 0 SS, 1 US, 2 SU, 3 UU ; I: integer (1) / fractional (0) */
      d->op = OP_MULACC; d->sub = (uint8_t)sub; d->sz = L ? SZ_L : SZ_W; d->x = (uint8_t)FV('A');
      d->x2 = (uint8_t)FV('I'); d->wbr = (uint8_t)FV('w'); d->k2 = 0;
      set_src(d, FV('p'), FV('s'), 0);
      break;
    case K_MULACCL:  /* sub 0: slit8 (V: Ws signed -> SS else US); sub 1: lit8 (V: SU else UU) */
      d->op = OP_MULACC; d->sz = L ? SZ_L : SZ_W; d->x = (uint8_t)FV('A'); d->x2 = 1; d->k2 = 1;
      if (sub == 0) { d->sub = FV('V') ? 0 : 1; d->k = sext32(FV('k'), 8); }
      else { d->sub = FV('V') ? 2 : 3; d->k = (int32_t)FV('k'); }
      set_src(d, FV('p'), FV('s'), 0);
      break;
    case K_DIV:  /* sub 0 S, 1 U, 2 F; L: 32/16 */
      d->op = OP_DIV; d->sub = (uint8_t)sub; d->sz = L ? SZ_L : SZ_W; d->wbr = (uint8_t)FV('w'); d->sr = (uint8_t)FV('s');
      d->wmask = (uint16_t)((1u << d->wbr) | (1u << ((d->wbr + 1) & 15)));
      break;
    case K_DIVL:
      d->op = OP_DIVL; d->sub = (uint8_t)sub; d->sz = SZ_L; d->wbr = (uint8_t)FV('w'); d->sr = (uint8_t)FV('s');
      d->wmask = (uint16_t)((1u << d->wbr) | (1u << ((d->wbr + 1) & 15)));
      break;
    case K_BRACC: {
      int off = sext32(FV('n'), 20);
      d->op = OP_BRACC; d->sub = (uint8_t)sub; d->k = off;
      d->addr = (addr + 4 + 2 * (uint32_t)off) & 0xFFFFFE;
      break;
    }
    case K_BRA:
      d->op = OP_BRA; d->k = sext32(FV('n'), 20); d->addr = (addr + 4 + 2 * (uint32_t)d->k) & 0xFFFFFE;
      break;
    case K_BRAW:   d->op = OP_BRAW;   d->sr = (uint8_t)FV('s'); d->cyc = 2; break;
    case K_RCALL:
      d->op = OP_RCALL; d->k = sext32(FV('n'), 20); d->addr = (addr + 4 + 2 * (uint32_t)d->k) & 0xFFFFFE;
      d->wmask = 1u << 15;
      break;
    case K_RCALLW: d->op = OP_RCALLW; d->sr = (uint8_t)FV('s'); d->cyc = 2; d->wmask = 1u << 15; break;
    case K_CALL:   d->op = OP_CALL; d->addr = (FV('n') << 1) & 0xFFFFFE; d->wmask = 1u << 15; break;
    case K_CALLW:  d->op = OP_CALLW; d->sr = (uint8_t)FV('s'); d->cyc = 2; d->wmask = 1u << 15; break;
    case K_GOTO:   d->op = OP_GOTO; d->addr = (FV('n') << 1) & 0xFFFFFE; break;
    case K_GOTOW:  d->op = OP_GOTOW; d->sr = (uint8_t)FV('s'); d->cyc = 2; break;
    case K_RETLW:
      d->op = OP_RETLW; d->sz = (uint8_t)size_lb(L, B); d->k = (int32_t)FV('k'); d->dr = (uint8_t)FV('d');
      d->cyc = 3; d->rmask = 1u << 15; d->wmask = (uint16_t)(1u << d->dr);
      break;
    case K_REPEATL: d->op = OP_REPEAT; d->k = (int32_t)FV('k'); break;
    case K_REPEATW: d->op = OP_REPEATW; d->sr = (uint8_t)FV('s'); break;
    case K_DTB:
      d->op = OP_DTB; d->sr = (uint8_t)FV('s'); d->k = sext32(FV('n'), 16);
      d->addr = (addr + 4 + 2 * (uint32_t)d->k) & 0xFFFFFE; d->wmask = (uint16_t)(1u << d->sr);
      break;
    case K_LNK16:
      d->op = OP_LNK; d->k = (int32_t)(FV('k') & ~3u); d->rmask = 1u << 15; d->wmask = (1u << 14) | (1u << 15);
      break;
    case K_PUSHF: d->op = OP_PUSHF; d->addr = FV('f'); d->rmask = 1u << 15; d->wmask = 1u << 15; break;
    case K_POPF:  d->op = OP_POPF;  d->addr = FV('f'); d->rmask = 1u << 15; d->wmask = 1u << 15; break;
    case K_NOPR:  d->op = OP_NOP; break;
    case K_BREAK: d->op = OP_BREAK; d->cyc = 3; break;
    case K_RESET: d->op = OP_RESET; break;
    case K_BOOTSWP: d->op = OP_NOP; d->cyc = 2; break;
    case K_DISICTL:
      d->op = OP_DISICTL; d->x = (uint8_t)FV('W'); d->k = (int32_t)FV('k'); d->sub = (uint8_t)sub; d->sr = (uint8_t)FV('s');
      if (d->x) set_dst(d, FV('q'), FV('d'), 0);
      break;
    case K_CTXTSWPW: d->op = OP_CTXTSWP; d->sr = (uint8_t)FV('s'); d->x = 1; d->cyc = 2; break;
    case K_FF1L: case K_FF1R: case K_FBCL:
      d->op = OP_FF; d->sub = (uint8_t)(p->kind - K_FF1L); d->sz = FV('L') ? SZ_L : SZ_W;
      set_src(d, FV('p'), FV('s'), 0); d->dr = (uint8_t)FV('d'); d->wmask |= (uint16_t)(1u << d->dr);
      break;
    case K_FLIM: case K_FLIMV: case K_MINW: case K_MAXW:
      d->op = OP_FLIM; d->sub = (uint8_t)(p->kind - K_FLIM); d->sz = FV('L') ? SZ_L : SZ_W;
      d->wbr = (uint8_t)FV('w'); d->x = (uint8_t)FV('V');
      set_src(d, FV('p'), FV('s'), 0); set_dst(d, FV('p'), FV('s'), 0);
      if (p->kind == K_FLIMV) {
        d->dr2 = (uint8_t)FV('d'); d->dm2 = (uint8_t)FV('q'); d->cyc = 2;
        d->wmask |= (FV('q') == M_DIR ? (uint16_t)(1u << FV('d')) : 0) | ea_mod_mask(FV('q'), FV('d'));
      }
      break;
    case K_LAC: case K_LLAC: case K_LUAC: case K_ADDACW: case K_SUBACW: case K_SFTACW:
      d->op = OP_ACCLD;
      d->sub = (uint8_t)(p->kind == K_LAC ? 0 : p->kind == K_LLAC ? 1 : p->kind == K_LUAC ? 2 :
                         p->kind == K_ADDACW ? 3 : p->kind == K_SUBACW ? 4 : 5);
      d->sz = (p->kind == K_LLAC || p->kind == K_LUAC) ? SZ_L : (FV('L') ? SZ_L : SZ_W);
      d->x = (uint8_t)FV('A'); d->k = sext32(FV('k'), 6);
      set_src(d, FV('p'), FV('s'), FV('w'));
      break;
    case K_SAC: case K_SACR: case K_SLAC: case K_SUAC: case K_SACRW:
      d->op = OP_ACCST;
      d->sub = (uint8_t)(p->kind == K_SAC ? 0 : p->kind == K_SACR ? 1 : p->kind == K_SLAC ? 2 :
                         p->kind == K_SUAC ? 3 : 4);
      d->sz = (p->kind == K_SLAC || p->kind == K_SUAC) ? SZ_L : (FV('L') ? SZ_L : SZ_W);
      d->x = (uint8_t)FV('A'); d->k = sext32(FV('k'), 6); d->sr = (uint8_t)FV('s');
      set_dst(d, FV('q'), FV('d'), FV('w'));
      break;
    case K_SFTACL: d->op = OP_SFTACL; d->x = (uint8_t)FV('A'); d->k = sext32(FV('k'), 6); break;
    case K_NORM: case K_MINACCV: case K_MAXACCV:
      d->op = OP_ACCX; d->sub = (uint8_t)(p->kind == K_NORM ? 0 : p->kind == K_MINACCV ? 1 : 2);
      d->sz = FV('L') ? SZ_L : SZ_W; d->x = (uint8_t)FV('A'); d->k2 = (int32_t)FV('V');
      set_dst(d, FV('q'), FV('d'), FV('w')); if (d->sub) d->cyc = 2;
      break;
    case K_MAC: case K_SQR: case K_ED:
      d->op = OP_DSPMAC; d->sz = FV('L') ? SZ_L : SZ_W; d->x = (uint8_t)FV('A');
      d->sub = (uint8_t)((p->kind == K_MAC ? 0 : p->kind == K_SQR ? 4 : 8) + sub);
      d->wbr = (uint8_t)FV('w'); d->sr = (uint8_t)FV('s');
      d->k = (int32_t)((FV('I') << 2) | FV('i'));
      d->k2 = p->kind == K_SQR ? -1 : (int32_t)((FV('J') << 2) | FV('j'));
      d->x2 = (uint8_t)FV('a');
      if (p->kind == K_ED) d->cyc = 2;
      break;
    case K_FPUCTL:  /* AND/IOR lit16, FSR/FCR (zz = coprocessor, ss = register) */
      d->op = OP_FPUCTL; d->sub = (uint8_t)sub; d->k = (int32_t)FV('k'); d->x = (uint8_t)FV('s');
      break;
    case K_FMOV:
      /* FPU register moves. sub: 0 Fs -> (EAd) (q/d/w), 1 (EAs) -> Fd (p/s/w), 2 Fs -> [Wnd+slit14],
         3 [Wns+slit14] -> Fd, 4 lit32 -> Fd, 5 Fs -> Fd.  x2 = R (FPU special register). */
      d->op = OP_FMOV; d->sub = (uint8_t)sub; d->sz = SZ_L; d->x2 = (uint8_t)FV('R');
      switch (sub) {
        case 0: d->x = (uint8_t)FV('s'); set_dst(d, FV('q'), FV('d'), FV('w')); break;
        case 1: d->x = (uint8_t)FV('d'); set_src(d, FV('p'), FV('s'), FV('w')); break;
        case 2: d->x = (uint8_t)FV('s'); d->dr = (uint8_t)FV('d'); d->k = sext32(FV('k'), 12) * 4;
                d->dptr = (uint16_t)(1u << d->dr); break;
        case 3: d->x = (uint8_t)FV('d'); d->sr = (uint8_t)FV('s'); d->k = sext32(FV('k'), 12) * 4;
                d->rmask = (uint16_t)(1u << d->sr); break;
        case 4: {
          uint32_t w1 = (uint32_t)(w64 >> 32), w2 = (uint32_t)w64;
          d->k = (int32_t)((((w2 >> 13) & 0x3F) << 26) | (((w2 >> 4) & 0x3F) << 20) | ((w1 >> 4) & 0xFFFFF));
          d->x = (uint8_t)FV('d'); d->cyc = 2; break;
        }
        default: d->x = (uint8_t)FV('d'); d->x2 = (uint8_t)FV('s'); break;
      }
      break;
    default: d->op = OP_ILL; break;
  }
#undef FV
}

/* 16-bit instructions (bit 15 = 0) */
static void decode16(ins_t *d, uint32_t addr, uint32_t h) {
  d->len = 2; d->cyc = 1;
  uint32_t hi8 = h >> 8, dd = (h >> 4) & 15, ss = h & 15;
  int L = (int)(hi8 & 1);
  switch (hi8) {
    case 0x00: d->op = OP_NEOP; d->cyc = 0; return;
    case 0x01: d->op = OP_NOP; return;
    case 0x02: case 0x03: /* mov.w/.l Ws, Wd */
      d->op = OP_MOV; d->sz = L ? SZ_L : SZ_W; set_src(d, M_DIR, ss, 0); set_dst(d, M_DIR, dd, 0); return;
    case 0x04: case 0x05: case 0x06: case 0x07:
      d->op = OP_FPUMOV; d->x = hi8 >= 6; d->sr = (uint8_t)(h & 15); d->k = (h >> 4) & 31; return;
    case 0x08: case 0x09: case 0x0A: case 0x0B: case 0x0C: case 0x0D: case 0x0E: case 0x0F: {
      /* 0000 1?Fk kkkk ssss : mov.l Ws, [W15-lit7] / [W14+slit7] ; mov.l [..], Wd */
      int load = (int)((h >> 10) & 1), F = (int)((h >> 9) & 1), k5 = (int)((h >> 4) & 31);
      int off = F ? sext32((uint32_t)k5, 5) * 4 : -(32 - k5) * 4;  /* W15: implied sign bit (k5 = 0: -128) */
      d->sz = SZ_L; d->k = off;
      if (load) {
        d->op = OP_MOVLOS; d->sr = (uint8_t)(F ? 14 : 15); d->dr = (uint8_t)ss;
        d->rmask = (uint16_t)(1u << d->sr); d->wmask = (uint16_t)(1u << d->dr);
      } else {
        d->op = OP_MOVLOD; d->dr = (uint8_t)(F ? 14 : 15); d->sr = (uint8_t)ss; d->dptr = (uint16_t)(1u << d->dr);
      }
      return;
    }
    case 0x10: case 0x11: /* mov.l #lit5, Wd */
      d->op = OP_MOVL; d->sz = SZ_L; d->k = (int32_t)((h >> 4) & 31); set_dst(d, M_DIR, ss, 0); return;
    case 0x14: case 0x15: case 0x16: case 0x17: /* mulss/muluu .w/.l : Wd = Wd * Ws */
      d->op = OP_MUL; d->sub = hi8 < 0x16 ? 0 : 3; d->sz = L ? SZ_L : SZ_W; d->x = 0;
      d->wbr = (uint8_t)dd; set_src(d, M_DIR, ss, 0); d->dr = (uint8_t)dd; d->wmask |= (uint16_t)(1u << dd); return;
    case 0x1C: case 0x1D: /* mov [--Ws], Wd */
      d->op = OP_MOV; d->sz = L ? SZ_L : SZ_W; set_src(d, M_PREDEC, ss, 0); set_dst(d, M_DIR, dd, 0); return;
    case 0x1E: case 0x1F: /* mov Ws, [Wd++] */
      d->op = OP_MOV; d->sz = L ? SZ_L : SZ_W; set_src(d, M_DIR, ss, 0); set_dst(d, M_POSTINC, dd, 0); return;
    case 0x20: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25: { /* asr/lsr/sl.l Ws, #lit5, Ws */
      int sub = (int)((h >> 9) & 3);
      d->op = OP_SHL; d->sub = (uint8_t)(sub == 0 ? U_ASR : sub == 1 ? U_LSR : U_SL); d->sz = SZ_L;
      d->k = (int32_t)((h >> 4) & 31); d->x = 1; set_src(d, M_DIR, ss, 0); set_dst(d, M_DIR, ss, 0);
      return;
    }
    case 0x26: case 0x27: case 0x2E: case 0x2F: d->op = OP_FPUPUSH; d->x = hi8 >= 0x2E; d->k = (int32_t)h; return;
    case 0x28: case 0x29: case 0x2A: case 0x2B: case 0x2C: case 0x2D: { /* asr/lsr/sl .w/.l Ws, Wd */
      int sub = (int)((hi8 - 0x28) >> 1);
      d->op = OP_UNW; d->sub = (uint8_t)(sub == 0 ? U_ASR : sub == 1 ? U_LSR : U_SL); d->sz = L ? SZ_L : SZ_W;
      set_src(d, M_DIR, ss, 0); set_dst(d, M_DIR, dd, 0); return;
    }
    case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35: case 0x36: case 0x37: {
      static const uint8_t u[4] = {U_RLC, U_RLNC, U_RRC, U_RRNC};
      d->op = OP_UNW; d->sub = u[(hi8 - 0x30) >> 1]; d->sz = L ? SZ_L : SZ_W;
      set_src(d, M_DIR, ss, 0); set_dst(d, M_DIR, dd, 0); return;
    }
    case 0x38: case 0x39: case 0x3A: case 0x3B: /* cp/cpb .w/.l Ws, #lit4 */
      d->op = OP_CP; d->sub = hi8 < 0x3A ? A_SUB : A_SUBB; d->sz = L ? SZ_L : SZ_W; d->k = (int32_t)dd; d->x = 2;
      set_src(d, M_DIR, ss, 0); return;
    case 0x3C: case 0x3D: case 0x3E: case 0x3F: /* cp/cpb .w/.l Wb, Ws */
      d->op = OP_CP; d->sub = hi8 < 0x3E ? A_SUB : A_SUBB; d->sz = L ? SZ_L : SZ_W; d->wbr = (uint8_t)dd; d->x = 0;
      set_src(d, M_DIR, ss, 0); return;
    case 0x40: case 0x41: case 0x42: case 0x43: case 0x44: case 0x45: case 0x46: case 0x47: case 0x48: case 0x49: {
      /* 0100 ooob bbbb ssss: sizes as printed by objdump (bclr.l bset.l btg.b btst.lz btsts.bz) */
      static const uint8_t bs[5] = {B_CLR, B_SET, B_TG, B_TST, B_TSTS};
      static const uint8_t bz[5] = {SZ_L, SZ_L, SZ_L, SZ_L, SZ_L};  /* 32-bit, bit 0..31 */
      int o = (int)((hi8 - 0x40) >> 1);
      d->op = OP_BITW; d->sub = bs[o]; d->sz = bz[o]; d->k = (int32_t)((h >> 4) & 31); d->x = 0;
      set_src(d, M_DIR, ss, 0); if (bs[o] != B_TST) set_dst(d, M_DIR, ss, 0);
      return;
    }
    case 0x4A: case 0x4B: /* bsw.wz/.lz Ws, Wb */
      d->op = OP_BSW; d->sz = L ? SZ_L : SZ_W; d->wbr = (uint8_t)dd; d->x = 0;
      set_src(d, M_DIR, ss, 0); set_dst(d, M_DIR, ss, 0); return;
    case 0x4C: case 0x4D: /* btst.wz/.lz Ws, Wb */
      d->op = OP_BTSTWB; d->sz = L ? SZ_L : SZ_W; d->wbr = (uint8_t)dd; d->x = 0; set_src(d, M_DIR, ss, 0); return;
    case 0x60: case 0x61: case 0x62: case 0x63: case 0x64: case 0x65: case 0x66: case 0x67:
    case 0x68: case 0x69: case 0x6A: case 0x6B: case 0x6C: case 0x6D: case 0x6E: case 0x6F:
    case 0x70: case 0x71: {
      /* 0110 oooL dddd ssss : Wd = Wd op Ws */
      static const uint8_t a[9] = {A_ADD, A_ADDC, A_SUB, A_SUBB, A_AND, A_IOR, A_SUBR, A_SUBBR, A_XOR};
      d->op = OP_ALU; d->sub = a[(hi8 - 0x60) >> 1]; d->sz = L ? SZ_L : SZ_W; d->wbr = (uint8_t)dd;
      set_src(d, M_DIR, ss, 0); set_dst(d, M_DIR, dd, 0); return;
    }
    case 0x72: case 0x73: {
      int lo = (int)(h & 15), k5 = (int)((h >> 4) & 31), A = (int)((h >> 8) & 1);
      switch (lo) {
        case 0: d->op = OP_RETFIE; d->cyc = 4; d->rmask = 1u << 15; return;
        case 1: d->op = OP_RETURN; d->cyc = 3; d->rmask = 1u << 15; return;
        case 2: d->op = OP_BREAK; d->cyc = 3; return;
        case 3: d->op = OP_ULNK; d->rmask = 1u << 14; d->wmask = (1u << 14) | (1u << 15); return;
        case 5: d->op = OP_NOP; return;  /* clrwdt */
        case 6: d->op = OP_CTXTSWP; d->k = k5 & 7; d->x = 0; d->cyc = 2; return;
        case 7: d->op = OP_PWRSAV; d->cyc = 2; return;
        case 8: case 9: case 10: case 11: case 12: case 13:
          d->op = OP_ACCOP; d->sub = (uint8_t)(lo - 8); d->x = (uint8_t)A; return; /* add sub neg min clr max */
        case 14: d->op = OP_LNK; d->k = k5 * 4; d->rmask = 1u << 15; d->wmask = (1u << 14) | (1u << 15); return;
        case 15: d->op = OP_REPEAT; d->k = k5; return;
        default: d->op = OP_ILL; return;
      }
    }
    case 0x74: case 0x75: /* add.l #lit5, Wn  (x2: 16-bit form, see the --mdb-compat OV quirk) */
      d->op = OP_ALUL7; d->sub = A_ADD; d->sz = SZ_L; d->k = (int32_t)((h >> 4) & 31); d->x2 = 1;
      set_src(d, M_DIR, ss, 0); set_dst(d, M_DIR, ss, 0); return;
    case 0x76: case 0x77: /* sub.l #lit5, Wn */
      d->op = OP_ALUL7; d->sub = A_SUB; d->sz = SZ_L; d->k = (int32_t)((h >> 4) & 31);
      set_src(d, M_DIR, ss, 0); set_dst(d, M_DIR, ss, 0); return;
    case 0x78: case 0x79: /* com .w/.l Ws, Wd */
      d->op = OP_UNW; d->sub = U_COM; d->sz = L ? SZ_L : SZ_W; set_src(d, M_DIR, ss, 0); set_dst(d, M_DIR, dd, 0); return;
    case 0x7A: case 0x7B: /* subr .w/.l Ws, #0, Wd  (negate) */
      d->op = OP_ALUL7; d->sub = A_SUBR; d->sz = L ? SZ_L : SZ_W; d->k = 0;
      set_src(d, M_DIR, ss, 0); set_dst(d, M_DIR, dd, 0); return;
    case 0x7C: case 0x7D: /* se.w / se (byte) Ws, Wd */
      d->op = OP_SE; d->sz = hi8 == 0x7C ? SZ_W : SZ_B; set_src(d, M_DIR, ss, 0); d->dr = (uint8_t)dd; d->dm = M_DIR;
      d->wmask |= (uint16_t)(1u << dd); return;
    case 0x7E: case 0x7F: /* ze.w / ze (byte) */
      d->op = OP_ZE; d->sz = hi8 == 0x7E ? SZ_W : SZ_B; set_src(d, M_DIR, ss, 0); d->dr = (uint8_t)dd; d->dm = M_DIR;
      d->wmask |= (uint16_t)(1u << dd); return;
    default: d->op = OP_ILL; return;
  }
  (void)addr;
}
