#include <stdint.h>
static uint64_t cpu_cycles_latch = 0;
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint16_t word;
typedef int16_t sword;
typedef uint8_t byte;
typedef int8_t sbyte;

#define MAX_AVR_FLASH (128 * 1024)
#define PC_MASK 0x1ffff
#define MAX_AVR_SRAM (64 * 1024)
#define SRAM_MASK (MAX_AVR_SRAM - 1)

#define SREG 0x5F
#define REG_SP 0x5D
#define EIND 0x5C
#define RAMPZ 0x5B

#define REGX 0x1a
#define REGY 0x1c
#define REGZ 0x1e
#define REGZ_LO 0x1e
#define REGZ_HI 0x1f

#define SREG_I 0x80
#define SREG_T 0x40
#define SREG_H 0x20
#define SREG_S 0x10
#define SREG_V 0x08
#define SREG_N 0x04
#define SREG_Z 0x02
#define SREG_C 0x01

enum avr_opcode {
  OP_unknown = 0,
  OP_bad,
  OP_nop,
  OP_rjmp,
  OP_rcall,
  OP_ret,
  OP_reti,
  OP_break,
  OP_brbs,
  OP_brbc,
  OP_bset,
  OP_bclr,
  OP_bld,
  OP_bst,
  OP_sbrc,
  OP_sbrs,
  OP_eor,
  OP_and,
  OP_andi,
  OP_or,
  OP_ori,
  OP_com,
  OP_swap,
  OP_neg,
  OP_out,
  OP_in,
  OP_cbi,
  OP_sbi,
  OP_sbic,
  OP_sbis,
  OP_ldi,
  OP_cpse,
  OP_cp,
  OP_cpi,
  OP_cpc,
  OP_sub,
  OP_sbc,
  OP_sbiw,
  OP_adiw,
  OP_add,
  OP_adc,
  OP_subi,
  OP_sbci,
  OP_inc,
  OP_dec,
  OP_lsr,
  OP_ror,
  OP_asr,
  OP_mul,
  OP_muls,
  OP_mulsu,
  OP_fmul,
  OP_fmuls,
  OP_fmulsu,
  OP_mov,
  OP_movw,
  OP_push,
  OP_pop,
  OP_st_X,
  OP_st_dec_X,
  OP_st_X_inc,
  OP_st_Y_inc,
  OP_st_dec_Y,
  OP_st_Z_inc,
  OP_st_dec_Z,
  OP_std_Y,
  OP_std_Z,
  OP_ldd_Y,
  OP_ldd_Z,
  OP_ld_Z_inc,
  OP_ld_dec_Z,
  OP_ld_Y_inc,
  OP_ld_dec_Y,
  OP_ld_X,
  OP_ld_X_inc,
  OP_ld_dec_X,
  OP_lpm,
  OP_lpm_Z,
  OP_lpm_inc_Z,
  OP_elpm,
  OP_elpm_Z,
  OP_elpm_inc_Z,
  OP_ijmp,
  OP_icall,
  OP_eijmp,
  OP_eicall,
#define OP_2words OP_jmp
  OP_jmp,
  OP_call,
  OP_sts,
  OP_lds
};

struct avr_insn_cell {
  word op;
  enum avr_opcode code : 8;
  byte r;
};

static struct avr_insn_cell flash[MAX_AVR_FLASH];
static byte sram[MAX_AVR_SRAM];
static unsigned int cpu_pc;
static uint64_t cpu_cycles;
static int avr_pc22 = 1; /* ATmega2560 has 22-bit PC */
static unsigned int min_sp;
static unsigned char shvalid[0x10000];

static int sign_ext(word val, int nb_bits) {
  if (val & (1 << (nb_bits - 1)))
    return val | -(1 << nb_bits);
  return val;
}

static inline byte get_r(word op) { return (op & 0xf) | ((op >> 5) & 0x10); }
static inline byte get_r16(word op) { return 16 + (op & 0xf); }
static inline byte get_r16_23(word op) { return 16 + (op & 0x7); }
static inline byte get_d(word op) { return (op >> 4) & 0x1f; }
static inline byte get_d16(word op) { return 16 + ((op >> 4) & 0x0f); }
static inline byte get_d16_23(word op) { return 16 + ((op >> 4) & 0x07); }
static inline byte get_A(word op) { return (op & 0x0f) | ((op & 0x600) >> 5); }
static inline byte get_biA(word op) { return (op >> 3) & 0x1f; }
static inline byte get_K(word op) { return (op & 0xf) | ((op & 0xf00) >> 4); }
static inline int get_k(word op) { return sign_ext((op & 0x3f8) >> 3, 7); }
static inline byte get_d24(word op) { return 24 + ((op >> 3) & 6); }
static inline byte get_k6(word op) { return (op & 0xf) | ((op >> 2) & 0x30); }
static inline byte get_q(word op) {
  return (op & 7) | ((op >> 7) & 0x18) | ((op >> 8) & 0x20);
}
static inline byte get_b(word op) { return (op & 7); }

static inline word read_word(unsigned int addr) {
  return sram[addr] | (sram[addr + 1] << 8);
}

static inline void write_word(unsigned int addr, word w) {
  sram[addr] = w;
  sram[addr + 1] = w >> 8;
  if (addr == REG_SP && w < min_sp) {
    min_sp = w;
  }
}

static inline word read_word_post_inc(unsigned int addr) {
  word v = read_word(addr);
  write_word(addr, v + 1);
  return v;
}

static inline word read_word_pre_dec(unsigned int addr) {
  word v = read_word(addr) - 1;
  write_word(addr, v);
  return v;
}

static void update_flags_logic(byte res) {
  sram[SREG] &= ~(SREG_S | SREG_V | SREG_N | SREG_Z);
  if (res == 0) sram[SREG] |= SREG_Z;
  if (res & 0x80) sram[SREG] |= SREG_N | SREG_S;
}

static void update_flags_add(byte r, byte a, byte b) {
  byte carry;
  sram[SREG] &= ~(SREG_H | SREG_S | SREG_V | SREG_N | SREG_Z | SREG_C);
  if (r & 0x80) sram[SREG] |= SREG_N;
  carry = (a & b) | (a & ~r) | (b & ~r);
  if (carry & 0x08) sram[SREG] |= SREG_H;
  if (carry & 0x80) sram[SREG] |= SREG_C;
  if (((a & b & ~r) | (~a & ~b & r)) & 0x80) sram[SREG] |= SREG_V;
  if (!(sram[SREG] & SREG_N) ^ !(sram[SREG] & SREG_V)) sram[SREG] |= SREG_S;
  if (r == 0) sram[SREG] |= SREG_Z;
}

static void update_flags_sub(byte r, byte a, byte b) {
  byte carry;
  sram[SREG] &= ~(SREG_H | SREG_S | SREG_V | SREG_N | SREG_Z | SREG_C);
  if (r & 0x80) sram[SREG] |= SREG_N;
  carry = (~a & b) | (b & r) | (r & ~a);
  if (carry & 0x08) sram[SREG] |= SREG_H;
  if (carry & 0x80) sram[SREG] |= SREG_C;
  if (((a & ~b & ~r) | (~a & b & r)) & 0x80) sram[SREG] |= SREG_V;
  if (!(sram[SREG] & SREG_N) ^ !(sram[SREG] & SREG_V)) sram[SREG] |= SREG_S;
}

static enum avr_opcode decode(unsigned int pc) {
  word op1 = flash[pc].op;
  switch ((op1 >> 12) & 0x0f) {
    case 0x0:
      switch ((op1 >> 10) & 0x3) {
        case 0x0:
          switch ((op1 >> 8) & 0x3) {
            case 0x0:
              if (op1 == 0) return OP_nop;
              break;
            case 0x1:
              return OP_movw;
            case 0x2:
              return OP_muls;
            case 0x3:
              if (op1 & 0x80)
                return (op1 & 0x08) ? OP_fmulsu : OP_fmuls;
              else
                return (op1 & 0x08) ? OP_fmul : OP_mulsu;
          }
          break;
        case 0x1:
          return OP_cpc;
        case 0x2:
          flash[pc].r = SREG_C;
          return OP_sbc;
        case 0x3:
          flash[pc].r = 0;
          return OP_add;
      }
      break;
    case 0x1:
      switch ((op1 >> 10) & 0x3) {
        case 0x0:
          return OP_cpse;
        case 0x1:
          return OP_cp;
        case 0x2:
          flash[pc].r = 0;
          return OP_sub;
        case 0x3:
          flash[pc].r = SREG_C;
          return OP_adc;
      }
      break;
    case 0x2:
      switch ((op1 >> 10) & 0x3) {
        case 0x0:
          return OP_and;
        case 0x1:
          return OP_eor;
        case 0x2:
          return OP_or;
        case 0x3:
          return OP_mov;
      }
      break;
    case 0x3:
      return OP_cpi;
    case 0x4:
      return OP_sbci;
    case 0x5:
      return OP_subi;
    case 0x6:
      return OP_ori;
    case 0x7:
      return OP_andi;
    case 0x8:
    case 0xa:
      flash[pc].r = get_q(op1);
      if (op1 & 0x0200)
        return (op1 & 0x0008) ? OP_std_Y : OP_std_Z;
      else
        return (op1 & 0x0008) ? OP_ldd_Y : OP_ldd_Z;
    case 0x9:
      switch ((op1 >> 8) & 0xf) {
        case 0x0:
        case 0x1:
          switch (op1 & 0xf) {
            case 0x0: return OP_lds;
            case 0x1: return OP_ld_Z_inc;
            case 0x2: return OP_ld_dec_Z;
            case 0x4: return OP_lpm_Z;
            case 0x5: return OP_lpm_inc_Z;
            case 0x6: return OP_elpm_Z;
            case 0x7: return OP_elpm_inc_Z;
            case 0x9: return OP_ld_Y_inc;
            case 0xa: return OP_ld_dec_Y;
            case 0xc: return OP_ld_X;
            case 0xd: return OP_ld_X_inc;
            case 0xe: return OP_ld_dec_X;
            case 0xf: return OP_pop;
          }
          break;
        case 0x2:
        case 0x3:
          switch (op1 & 0xf) {
            case 0x0: return OP_sts;
            case 0x1: return OP_st_Z_inc;
            case 0x2: return OP_st_dec_Z;
            case 0x9: return OP_st_Y_inc;
            case 0xa: return OP_st_dec_Y;
            case 0xc: return OP_st_X;
            case 0xd: return OP_st_X_inc;
            case 0xe: return OP_st_dec_X;
            case 0xf: return OP_push;
          }
          break;
        case 0x4:
        case 0x5:
          switch (op1 & 0xf) {
            case 0x0: return OP_com;
            case 0x1: return OP_neg;
            case 0x2: return OP_swap;
            case 0x3: return OP_inc;
            case 0x5:
              flash[pc].r = 0x80;
              return OP_asr;
            case 0x6:
              flash[pc].r = 0;
              return OP_lsr;
            case 0x7: return OP_ror;
            case 0x8:
              switch ((op1 >> 4) & 0x1f) {
                case 0x00 ... 0x07: return OP_bset;
                case 0x08 ... 0x0f: return OP_bclr;
                case 0x10: return OP_ret;
                case 0x11: return OP_reti;
                case 0x18: return OP_break;
                case 0x19: return OP_break;
                case 0x1a: return OP_nop; /* WDR */
                case 0x1c: return OP_lpm;
                case 0x1d: return OP_elpm;
              }
              break;
            case 0x9:
              switch ((op1 >> 4) & 0x1f) {
                case 0x00: return OP_ijmp;
                case 0x01: return OP_eijmp;
                case 0x10: return OP_icall;
                case 0x11: return OP_eicall;
              }
              break;
            case 0xa: return OP_dec;
            case 0xc:
            case 0xd:
              flash[pc].r = ((op1 & 0x1f0) >> 3) | (op1 & 1);
              return OP_jmp;
            case 0xe:
            case 0xf:
              flash[pc].r = ((op1 & 0x1f0) >> 3) | (op1 & 1);
              return OP_call;
          }
          break;
        case 0x6: return OP_adiw;
        case 0x7: return OP_sbiw;
        case 0x8: return OP_cbi;
        case 0x9: return OP_sbic;
        case 0xa: return OP_sbi;
        case 0xb: return OP_sbis;
        case 0xc ... 0xf: return OP_mul;
      }
      break;
    case 0xb:
      flash[pc].r = get_A(op1);
      return (((op1 >> 11) & 1) == 0) ? OP_in : OP_out;
    case 0xc:
      return OP_rjmp;
    case 0xd:
      return OP_rcall;
    case 0xe:
      return OP_ldi;
    case 0xf:
      switch ((op1 >> 9) & 7) {
        case 0:
        case 1:
          flash[pc].r = 1 << (op1 & 7);
          return OP_brbs;
        case 2:
        case 3:
          flash[pc].r = 1 << (op1 & 7);
          return OP_brbc;
        case 4:
          if ((op1 & 8) == 0) {
            flash[pc].r = 1 << (op1 & 7);
            return OP_bld;
          }
          break;
        case 5:
          if ((op1 & 8) == 0) {
            flash[pc].r = 1 << (op1 & 7);
            return OP_bst;
          }
          break;
        case 6:
          if ((op1 & 8) == 0) {
            flash[pc].r = 1 << (op1 & 7);
            return OP_sbrc;
          }
          break;
        case 7:
          if ((op1 & 8) == 0) {
            flash[pc].r = 1 << (op1 & 7);
            return OP_sbrs;
          }
          break;
      }
      break;
  }
  return OP_bad;
}

static void do_call(unsigned int npc, int is_2word) {
  unsigned int sp = read_word(REG_SP);
  sram[sp & SRAM_MASK] = cpu_pc; sp = (sp - 1) & SRAM_MASK;
  sram[sp & SRAM_MASK] = cpu_pc >> 8; sp = (sp - 1) & SRAM_MASK;
  if (avr_pc22) {
    sram[sp & SRAM_MASK] = cpu_pc >> 16; sp = (sp - 1) & SRAM_MASK;
    cpu_cycles++;
  }
  write_word(REG_SP, sp);
  shvalid[(sp+1)&0xFFFF] = shvalid[(sp+2)&0xFFFF] = shvalid[(sp+3)&0xFFFF] = 1;
  cpu_pc = npc & PC_MASK;
  cpu_cycles += is_2word ? 3 : 2;
}

static int get_insn_length(unsigned int p) {
  if (flash[p].code == OP_unknown) flash[p].code = decode(p);
  return (flash[p].code >= OP_2words) ? 2 : 1;
}

static void gen_mul(unsigned int res) {
  write_word(0, res);
  sram[SREG] &= ~(SREG_Z | SREG_C);
  if ((res & 0xffff) == 0) sram[SREG] |= SREG_Z;
  if (res & 0x8000) sram[SREG] |= SREG_C;
  cpu_cycles++;
}

static void gen_fmul(unsigned int raw) {
  word res = (word)(raw << 1);
  write_word(0, res);
  sram[SREG] &= ~(SREG_Z | SREG_C);
  if (res == 0) sram[SREG] |= SREG_Z;
  if (raw & 0x8000) sram[SREG] |= SREG_C;
  cpu_cycles++;
}

static unsigned int isr_last_out_sreg = 0;
static unsigned long isr_viol = 0, isr_spviol = 0;
static unsigned int last_inv_sp = 0xFFFF;
static unsigned long isr_rdviol = 0;
static unsigned int rng_lo = 0, rng_hi = 0xFFFFFF;
static FILE *trace_f;
static inline unsigned int chkld(unsigned int addr, unsigned int pc) {
  if (trace_f && pc >= rng_lo && pc < rng_hi) fprintf(trace_f, "M R %x\n", addr);
  if (!shvalid[addr] && pc >= rng_lo && pc < rng_hi) {
    if (isr_rdviol < 2000) fprintf(stderr, "RDVIOL pc=0x%x addr=0x%x sp=0x%x\n", pc*2, addr, read_word(REG_SP));
    isr_rdviol++;
  }
  return addr;
}
static inline void isr_prestep(void) {
  if (trace_f && cpu_pc >= rng_lo && cpu_pc < rng_hi)
    fprintf(trace_f, "%x %x %x %x %x\n", cpu_pc*2, read_word(REG_SP), read_word(26), read_word(28), read_word(30));
  if ((sram[SREG] & SREG_I) && isr_last_out_sreg != cpu_pc - 1) {
    unsigned int sp = read_word(REG_SP);
    if (sp != last_inv_sp) {
      unsigned int a;
      for (a = sp - 160; a <= sp; a++) shvalid[a & 0xFFFF] = 0;
      last_inv_sp = sp;
    }
  }
}
static inline unsigned int chkst(unsigned int addr, unsigned int pc) {
  if (trace_f && pc >= rng_lo && pc < rng_hi) fprintf(trace_f, "M W %x\n", addr);
  unsigned int sp = read_word(REG_SP);
  shvalid[addr & 0xFFFF] = !(addr <= sp && addr + 160 > sp && (sram[SREG] & SREG_I));
  if (addr >= 0x200 && addr <= sp && addr + 160 > sp && pc >= rng_lo && pc < rng_hi) {
    if (isr_viol < 2000) fprintf(stderr, "ISRVIOL pc=0x%x addr=0x%x sp=0x%x\n", pc*2, addr, sp);
    isr_viol++;
  }
  return addr;
}
static inline void mmio_write(word addr, byte val) {
  if (addr == 0x00C6) {
    putchar(val);
    fflush(stdout);
    sram[0x00C0] = 0x20;
  } else if (addr == 0x00F0) {
    cpu_cycles_latch = cpu_cycles;
  } else if (addr == 0x00F1) {
    printf("%llu", (unsigned long long)(cpu_cycles - cpu_cycles_latch));
    fflush(stdout);
  } else if (addr == 0x00FF) {
    fprintf(stderr, "ISR_SUMMARY st_below_sp=%lu nonatomic_sp=%lu rd_invalid=%lu\n", isr_viol, isr_spviol, isr_rdviol);
    if (trace_f) fclose(trace_f);
    exit(val);
  }
}

static void step_once(void) {
  unsigned int ipc;
  int code;
  word op;
  byte res, r, d, vd;

  isr_prestep();
again:
  code = flash[cpu_pc].code;
  op = flash[cpu_pc].op;

  ipc = cpu_pc;
  cpu_pc = (cpu_pc + 1) & PC_MASK;
  cpu_cycles++;

  switch (code) {
    case OP_unknown:
      flash[ipc].code = decode(ipc);
      cpu_pc = ipc;
      cpu_cycles--;
      goto again;
    case OP_nop:
      break;
    case OP_jmp:
      cpu_pc = ((flash[ipc].r << 16) | flash[ipc + 1].op) & PC_MASK;
      cpu_cycles += 2;
      break;
    case OP_call:
      cpu_pc++;
      do_call((flash[ipc].r << 16) | flash[ipc + 1].op, 1);
      break;
    case OP_rcall:
      do_call(cpu_pc + sign_ext(op & 0xfff, 12), 0);
      break;
    case OP_reti:
      sram[SREG] |= SREG_I;
      /* fallthrough */
    case OP_ret: {
      unsigned int sp = read_word(REG_SP);
      if (avr_pc22) {
        sp = (sp + 1) & SRAM_MASK;
        cpu_pc = sram[sp] << 16;
        cpu_cycles++;
      } else {
        cpu_pc = 0;
      }
      sp = (sp + 1) & SRAM_MASK;
      cpu_pc |= sram[sp] << 8;
      sp = (sp + 1) & SRAM_MASK;
      cpu_pc |= sram[sp];
      cpu_pc &= PC_MASK;
      write_word(REG_SP, sp);
      cpu_cycles += 3;
      break;
    }
    case OP_bld:
      d = get_d(op);
      r = flash[ipc].r;
      if (sram[SREG] & SREG_T)
        sram[d] |= r;
      else
        sram[d] &= ~r;
      break;
    case OP_bst:
      if (sram[get_d(op)] & flash[ipc].r)
        sram[SREG] |= SREG_T;
      else
        sram[SREG] &= ~SREG_T;
      break;
    case OP_sbrc:
    case OP_sbrs:
      if (((sram[get_d(op)] & flash[ipc].r) == 0) ^ ((op & 0x0200) != 0)) {
        int l = get_insn_length(cpu_pc);
        cpu_pc += l;
        cpu_cycles += l;
      }
      break;
    case OP_push: {
      unsigned int sp = read_word(REG_SP);
      shvalid[sp] = 1; if (trace_f && ipc >= rng_lo && ipc < rng_hi) fprintf(trace_f, "M W %x\n", sp); sram[sp--] = sram[get_d(op)];
      write_word(REG_SP, sp);
      cpu_cycles++;
      break;
    }
    case OP_pop: {
      unsigned int sp = read_word(REG_SP);
      ++sp; sram[get_d(op)] = sram[chkld(sp, ipc)];
      write_word(REG_SP, sp);
      cpu_cycles++;
      break;
    }
    case OP_bclr:
      sram[SREG] &= ~(1 << ((op >> 4) & 0x7));
      break;
    case OP_bset:
      sram[SREG] |= 1 << ((op >> 4) & 0x7);
      break;
    case OP_rjmp:
      cpu_pc = (cpu_pc + sign_ext(op & 0xfff, 12)) & PC_MASK;
      cpu_cycles++;
      break;
    case OP_eor:
      d = get_d(op);
      res = sram[d] ^ sram[get_r(op)];
      sram[d] = res;
      update_flags_logic(res);
      break;
    case OP_and:
      d = get_d(op);
      res = sram[d] & sram[get_r(op)];
      sram[d] = res;
      update_flags_logic(res);
      break;
    case OP_andi:
      d = get_d16(op);
      res = sram[d] & get_K(op);
      sram[d] = res;
      update_flags_logic(res);
      break;
    case OP_or:
      d = get_d(op);
      res = sram[d] | sram[get_r(op)];
      sram[d] = res;
      update_flags_logic(res);
      break;
    case OP_ori:
      d = get_d16(op);
      res = sram[d] | get_K(op);
      sram[d] = res;
      update_flags_logic(res);
      break;
    case OP_com:
      d = get_d(op);
      res = ~sram[d];
      sram[d] = res;
      update_flags_logic(res);
      sram[SREG] |= SREG_C;
      break;
    case OP_swap:
      d = get_d(op);
      vd = sram[d];
      sram[d] = (vd >> 4) | (vd << 4);
      break;
    case OP_neg:
      d = get_d(op);
      vd = sram[d];
      res = -vd;
      sram[d] = res;
      sram[SREG] &= ~(SREG_H | SREG_S | SREG_V | SREG_N | SREG_Z | SREG_C);
      if (res == 0)
        sram[SREG] |= SREG_Z;
      else
        sram[SREG] |= SREG_C;
      if (res == 0x80)
        sram[SREG] |= SREG_V | SREG_N;
      else if (res & 0x80)
        sram[SREG] |= SREG_N | SREG_S;
      if ((res | vd) & 0x08) sram[SREG] |= SREG_H;
      break;
    case OP_inc:
      d = get_d(op);
      res = sram[d] + 1;
      sram[d] = res;
      sram[SREG] &= ~(SREG_S | SREG_V | SREG_N | SREG_Z);
      if (res == 0x80)
        sram[SREG] |= SREG_V | SREG_N;
      else if (res & 0x80)
        sram[SREG] |= SREG_N | SREG_S;
      else if (res == 0)
        sram[SREG] |= SREG_Z;
      break;
    case OP_dec:
      d = get_d(op);
      res = sram[d] - 1;
      sram[d] = res;
      sram[SREG] &= ~(SREG_S | SREG_V | SREG_N | SREG_Z);
      if (res == 0x7f)
        sram[SREG] |= SREG_V | SREG_S;
      else if (res & 0x80)
        sram[SREG] |= SREG_N | SREG_S;
      else if (res == 0)
        sram[SREG] |= SREG_Z;
      break;
    case OP_lsr:
    case OP_asr:
      d = get_d(op);
      vd = sram[d];
      res = (vd >> 1) | (vd & flash[ipc].r);
      sram[d] = res;
      sram[SREG] &= ~(SREG_S | SREG_V | SREG_N | SREG_Z | SREG_C);
      if (vd & 1) sram[SREG] |= SREG_C | SREG_S;
      if (res & 0x80) sram[SREG] |= SREG_N;
      if (!(sram[SREG] & SREG_N) ^ !(sram[SREG] & SREG_C))
        sram[SREG] |= SREG_V;
      if (res == 0) sram[SREG] |= SREG_Z;
      break;
    case OP_ror:
      d = get_d(op);
      vd = sram[d];
      res = (vd >> 1) | (sram[SREG] << 7);
      sram[d] = res;
      sram[SREG] &= ~(SREG_S | SREG_V | SREG_N | SREG_Z | SREG_C);
      if (vd & 1) sram[SREG] |= SREG_C | SREG_S;
      if (res & 0x80) sram[SREG] |= SREG_N;
      if (!(sram[SREG] & SREG_N) ^ !(sram[SREG] & SREG_C))
        sram[SREG] |= SREG_V;
      if (res == 0) sram[SREG] |= SREG_Z;
      break;
    case OP_mul:
      gen_mul((word)sram[get_r(op)] * (word)sram[get_d(op)]);
      break;
    case OP_muls:
      gen_mul((sword)(sbyte)sram[get_r16(op)] *
              (sword)(sbyte)sram[get_d16(op)]);
      break;
    case OP_mulsu:
      gen_mul((sword)(word)sram[get_r16_23(op)] *
              (sword)(sbyte)sram[get_d16_23(op)]);
      break;
    case OP_fmul:
      gen_fmul((word)sram[get_r16_23(op)] * (word)sram[get_d16_23(op)]);
      break;
    case OP_fmuls:
      gen_fmul((sword)(sbyte)sram[get_r16_23(op)] *
               (sword)(sbyte)sram[get_d16_23(op)]);
      break;
    case OP_fmulsu:
      gen_fmul((sword)(word)sram[get_r16_23(op)] *
               (sword)(sbyte)sram[get_d16_23(op)]);
      break;
    case OP_adc:
    case OP_add:
      r = sram[get_r(op)];
      d = get_d(op);
      vd = sram[d];
      res = r + vd + (sram[SREG] & flash[ipc].r);
      sram[d] = res;
      update_flags_add(res, vd, r);
      break;
    case OP_sub:
      d = get_d(op);
      vd = sram[d];
      r = sram[get_r(op)];
      res = vd - r;
      sram[d] = res;
      update_flags_sub(res, vd, r);
      if (res == 0) sram[SREG] |= SREG_Z;
      break;
    case OP_sbc: {
      byte old = sram[SREG];
      d = get_d(op);
      vd = sram[d];
      r = sram[get_r(op)];
      res = vd - r - (old & SREG_C);
      sram[d] = res;
      update_flags_sub(res, vd, r);
      if (res == 0 && (old & SREG_Z)) sram[SREG] |= SREG_Z;
      break;
    }
    case OP_subi:
      d = get_d16(op);
      vd = sram[d];
      r = get_K(op);
      res = vd - r;
      sram[d] = res;
      update_flags_sub(res, vd, r);
      if (res == 0) sram[SREG] |= SREG_Z;
      break;
    case OP_sbci: {
      byte old = sram[SREG];
      d = get_d16(op);
      vd = sram[d];
      r = get_K(op);
      res = vd - r - (old & SREG_C);
      sram[d] = res;
      update_flags_sub(res, vd, r);
      if (res == 0 && (old & SREG_Z)) sram[SREG] |= SREG_Z;
      break;
    }
    case OP_mov:
      sram[get_d(op)] = sram[get_r(op)];
      break;
    case OP_movw:
      d = (op & 0xf0) >> 3;
      r = (op & 0x0f) << 1;
      sram[d] = sram[r];
      sram[d + 1] = sram[r + 1];
      break;
    case OP_out:
      d = get_A(op) + 0x20;
      res = sram[get_d(op)];
      sram[d] = res;
      if ((d == REG_SP || d == REG_SP + 1) && (sram[SREG] & SREG_I) && isr_last_out_sreg != ipc - 1) {
        if (isr_spviol < 2000) fprintf(stderr, "SPVIOL pc=0x%x\n", ipc*2);
        isr_spviol++;
      }
      if (d == SREG) isr_last_out_sreg = ipc;
      if ((d == REG_SP || d == REG_SP + 1) && read_word(REG_SP) < min_sp) {
        min_sp = read_word(REG_SP);
      }
      break;
    case OP_in:
      d = get_A(op) + 0x20;
      sram[get_d(op)] = sram[d];
      break;
    case OP_ldi:
      res = get_K(op);
      d = get_d16(op);
      sram[d] = res;
      break;
    case OP_lds:
      sram[get_d(op)] = sram[chkld(flash[cpu_pc].op, ipc)];
      cpu_pc++;
      cpu_cycles++;
      break;
    case OP_sts: {
      word addr = flash[cpu_pc].op;
      byte val = sram[get_d(op)];
      sram[addr] = val;
      cpu_pc++;
      cpu_cycles++;
      if (addr <= 0x00FF) mmio_write(addr, val);
      break;
    }
    case OP_cpse:
      if (sram[get_r(op)] == sram[get_d(op)]) {
        int l = get_insn_length(cpu_pc);
        cpu_pc += l;
        cpu_cycles += l;
      }
      break;
    case OP_cp:
      r = sram[get_r(op)];
      d = sram[get_d(op)];
      res = d - r;
      update_flags_sub(res, d, r);
      if (res == 0) sram[SREG] |= SREG_Z;
      break;
    case OP_cpi:
      r = get_K(op);
      d = sram[get_d16(op)];
      res = d - r;
      update_flags_sub(res, d, r);
      if (res == 0) sram[SREG] |= SREG_Z;
      break;
    case OP_cpc: {
      byte old = sram[SREG];
      d = sram[get_d(op)];
      r = sram[get_r(op)];
      res = d - r - (old & SREG_C);
      update_flags_sub(res, d, r);
      if (res == 0 && (old & SREG_Z)) sram[SREG] |= SREG_Z;
      break;
    }
    case OP_brbc:
      if (!(sram[SREG] & flash[ipc].r)) {
        cpu_pc = (cpu_pc + get_k(op)) & PC_MASK;
        cpu_cycles++;
      }
      break;
    case OP_brbs:
      if (sram[SREG] & flash[ipc].r) {
        cpu_pc = (cpu_pc + get_k(op)) & PC_MASK;
        cpu_cycles++;
      }
      break;
    case OP_ld_Z_inc:
      sram[get_d(op)] = sram[chkld(read_word_post_inc(REGZ) & SRAM_MASK, ipc)];
      cpu_cycles++;
      break;
    case OP_ld_dec_Z:
      sram[get_d(op)] = sram[chkld(read_word_pre_dec(REGZ) & SRAM_MASK, ipc)];
      cpu_cycles++;
      break;
    case OP_ld_X_inc:
      sram[get_d(op)] = sram[chkld(read_word_post_inc(REGX) & SRAM_MASK, ipc)];
      cpu_cycles++;
      break;
    case OP_ld_dec_X:
      sram[get_d(op)] = sram[chkld(read_word_pre_dec(REGX) & SRAM_MASK, ipc)];
      cpu_cycles++;
      break;
    case OP_ld_Y_inc:
      sram[get_d(op)] = sram[chkld(read_word_post_inc(REGY) & SRAM_MASK, ipc)];
      cpu_cycles++;
      break;
    case OP_ld_dec_Y:
      sram[get_d(op)] = sram[chkld(read_word_pre_dec(REGY) & SRAM_MASK, ipc)];
      cpu_cycles++;
      break;
    case OP_st_X:
      sram[chkst(read_word(REGX) & SRAM_MASK, ipc)] = sram[get_d(op)];
      cpu_cycles++;
      break;
    case OP_st_X_inc:
      sram[chkst(read_word_post_inc(REGX) & SRAM_MASK, ipc)] = sram[get_d(op)];
      cpu_cycles++;
      break;
    case OP_st_dec_X:
      sram[chkst(read_word_pre_dec(REGX) & SRAM_MASK, ipc)] = sram[get_d(op)];
      cpu_cycles++;
      break;
    case OP_st_Z_inc:
      sram[chkst(read_word_post_inc(REGZ) & SRAM_MASK, ipc)] = sram[get_d(op)];
      cpu_cycles++;
      break;
    case OP_st_dec_Z:
      sram[chkst(read_word_pre_dec(REGZ) & SRAM_MASK, ipc)] = sram[get_d(op)];
      cpu_cycles++;
      break;
    case OP_st_Y_inc:
      sram[chkst(read_word_post_inc(REGY) & SRAM_MASK, ipc)] = sram[get_d(op)];
      cpu_cycles++;
      break;
    case OP_st_dec_Y:
      sram[chkst(read_word_pre_dec(REGY) & SRAM_MASK, ipc)] = sram[get_d(op)];
      cpu_cycles++;
      break;
    case OP_std_Y:
      sram[chkst((read_word(REGY) + flash[ipc].r) & SRAM_MASK, ipc)] = sram[get_d(op)];
      cpu_cycles++;
      break;
    case OP_std_Z:
      sram[chkst((read_word(REGZ) + flash[ipc].r) & SRAM_MASK, ipc)] = sram[get_d(op)];
      cpu_cycles++;
      break;
    case OP_ldd_Z:
      sram[get_d(op)] = sram[chkld((read_word(REGZ) + flash[ipc].r) & SRAM_MASK, ipc)];
      cpu_cycles++;
      break;
    case OP_ldd_Y:
      sram[get_d(op)] = sram[chkld((read_word(REGY) + flash[ipc].r) & SRAM_MASK, ipc)];
      cpu_cycles++;
      break;
    case OP_ld_X:
      sram[get_d(op)] = sram[chkld(read_word(REGX) & SRAM_MASK, ipc)];
      cpu_cycles++;
      break;
    case OP_sbiw: {
      word wk = get_k6(op);
      d = get_d24(op);
      word wr = read_word(d);
      word wres = wr - wk;
      sram[SREG] &= ~(SREG_S | SREG_V | SREG_N | SREG_Z | SREG_C);
      if (wres == 0) sram[SREG] |= SREG_Z;
      if (wres & 0x8000) sram[SREG] |= SREG_N;
      if (wres & ~wr & 0x8000) sram[SREG] |= SREG_C;
      if (~wres & wr & 0x8000) sram[SREG] |= SREG_V;
      if (((~wres & wr) ^ wres) & 0x8000) sram[SREG] |= SREG_S;
      write_word(d, wres);
      cpu_cycles++;
      break;
    }
    case OP_adiw: {
      word wk = get_k6(op);
      d = get_d24(op);
      word wr = read_word(d);
      word wres = wr + wk;
      sram[SREG] &= ~(SREG_S | SREG_V | SREG_N | SREG_Z | SREG_C);
      if (wres == 0) sram[SREG] |= SREG_Z;
      if (wres & 0x8000) sram[SREG] |= SREG_N;
      if (~wres & wr & 0x8000) sram[SREG] |= SREG_C;
      if (wres & ~wr & 0x8000) sram[SREG] |= SREG_V;
      if (((wres & ~wr) ^ wres) & 0x8000) sram[SREG] |= SREG_S;
      write_word(d, wres);
      cpu_cycles++;
      break;
    }
    case OP_ijmp:
      cpu_pc = read_word(REGZ) & PC_MASK;
      cpu_cycles += 1;
      break;
    case OP_eijmp:
      cpu_pc = ((sram[0x5c] << 16) | read_word(REGZ)) & PC_MASK;
      cpu_cycles += 1;
      break;
    case OP_icall:
      do_call(read_word(REGZ), 0);
      break;
    case OP_eicall:
      do_call((sram[0x5c] << 16) | read_word(REGZ), 0);
      break;
    case OP_lpm: {
      unsigned int z = read_word(REGZ);
      word fw = flash[(z >> 1) & PC_MASK].op;
      sram[0] = (z & 1) ? (fw >> 8) : (fw & 0xff);
      cpu_cycles += 2;
      break;
    }
    case OP_lpm_Z: {
      unsigned int z = read_word(REGZ);
      word fw = flash[(z >> 1) & PC_MASK].op;
      sram[get_d(op)] = (z & 1) ? (fw >> 8) : (fw & 0xff);
      cpu_cycles += 2;
      break;
    }
    case OP_lpm_inc_Z: {
      unsigned int z = read_word_post_inc(REGZ);
      word fw = flash[(z >> 1) & PC_MASK].op;
      sram[get_d(op)] = (z & 1) ? (fw >> 8) : (fw & 0xff);
      cpu_cycles += 2;
      break;
    }
    case OP_elpm: {
      unsigned int ez = (sram[0x5b] << 16) | read_word(REGZ);
      word fw = flash[(ez >> 1) & PC_MASK].op;
      sram[0] = (ez & 1) ? (fw >> 8) : (fw & 0xff);
      cpu_cycles += 2;
      break;
    }
    case OP_elpm_Z: {
      unsigned int ez = (sram[0x5b] << 16) | read_word(REGZ);
      word fw = flash[(ez >> 1) & PC_MASK].op;
      sram[get_d(op)] = (ez & 1) ? (fw >> 8) : (fw & 0xff);
      cpu_cycles += 2;
      break;
    }
    case OP_elpm_inc_Z: {
      unsigned int z = read_word(REGZ);
      unsigned int ez = (sram[0x5b] << 16) | z;
      word fw = flash[(ez >> 1) & PC_MASK].op;
      sram[get_d(op)] = (ez & 1) ? (fw >> 8) : (fw & 0xff);
      ez = (ez + 1) & 0xffffff;
      write_word(REGZ, ez & 0xffff);
      sram[0x5b] = (ez >> 16) & 0xff;
      cpu_cycles += 2;
      break;
    }
    case OP_cbi:
      sram[0x20 + get_biA(op)] &= ~(1 << get_b(op));
      cpu_cycles += 1;
      break;
    case OP_sbi:
      sram[0x20 + get_biA(op)] |= (1 << get_b(op));
      cpu_cycles += 1;
      break;
    case OP_sbic:
      if ((sram[0x20 + get_biA(op)] & (1 << get_b(op))) == 0) {
        int l = get_insn_length(cpu_pc);
        cpu_pc += l;
        cpu_cycles += l;
      }
      break;
    case OP_sbis:
      if ((sram[0x20 + get_biA(op)] & (1 << get_b(op))) != 0) {
        int l = get_insn_length(cpu_pc);
        cpu_pc += l;
        cpu_cycles += l;
      }
      break;
    case OP_break:
      exit(0);
    default:
      fprintf(stderr, "Illegal opcode 0x%04x at pc=0x%x\n", op, ipc);
      exit(1);
  }
}


int main(int argc, char **argv) {
  if (argc < 2) return 1;
  uint64_t limit = (argc >= 3) ? strtoull(argv[2], NULL, 10) : 5000000000ULL;
  FILE *f = fopen(argv[1], "rb");
  if (!f) { perror("fopen"); return 1; }
  fseek(f, 0, SEEK_END);
  long fsize = ftell(f);
  fseek(f, 0, SEEK_SET);
  byte *buf = calloc(fsize + 4, 1);
  if (fread(buf, 1, fsize, f) != (size_t)fsize) return 1;
  fclose(f);
  for (int i = 0; i < MAX_AVR_FLASH; i++) flash[i].code = OP_unknown;
  for (long i = 0; i < fsize && (i / 2) < MAX_AVR_FLASH; i += 2) {
    flash[i / 2].op = buf[i] | (buf[i + 1] << 8);
  }
  free(buf);
  memset(sram, 0, sizeof(sram));
  memset(shvalid, 1, sizeof(shvalid));
  if (getenv("TRACE")) trace_f = fopen(getenv("TRACE"), "w");
  if (getenv("ISR_LO")) rng_lo = strtoul(getenv("ISR_LO"), NULL, 0) / 2;
  if (getenv("ISR_HI")) rng_hi = strtoul(getenv("ISR_HI"), NULL, 0) / 2;
  sram[0x00C0] = 0x20;
  avr_pc22 = 1;
  write_word(REG_SP, 0x21FF);
  cpu_pc = 0;
  cpu_cycles = 0;
  while (cpu_cycles < limit) {
    step_once();
  }
  fprintf(stderr, "\nSimulation hit cycle limit (%llu)\n", (unsigned long long)limit);
  return 1;
}
