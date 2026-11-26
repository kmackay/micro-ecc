/* pic24sim device setup (included from pic24sim.c) */
#include "pic24_sfr_por.h"

static uint32_t sfra(const device_t *dv, int r) { return dv->sfr[r] == 0xFFFF ? 0 : dv->sfr[r]; }

static int setup_device(const char *name) {
  char buf[64];
  const device_t *dv = pic24_find_device(name);
  if (!dv) {
    if (!strncasecmp(name, "PIC", 3) || !strncasecmp(name, "DSPIC", 5)) return 0;
    snprintf(buf, sizeof buf, "PIC%s", name);
    dv = pic24_find_device(buf);
    if (!dv) { snprintf(buf, sizeof buf, "DSPIC%s", name[0] == '3' ? name : name); dv = pic24_find_device(buf); }
    if (!dv) return 0;
  }
  devname_s = dv->name;
  core = dv->core;
  has_dsp = dv->dsp;
  eds = dv->has_eds;
  eds_autopage = eds && core != CORE_CLASSIC;
  progend = (uint32_t)dv->flash_end;
  if (progend < dv->code_end) progend = (uint32_t)dv->code_end;
  pmwords = progend / 2 + 2;
  pm = malloc(pmwords * sizeof *pm);
  for (uint32_t i = 0; i < pmwords; i++) pm[i] = 0xFFFFFF;
  pmset = calloc(pmwords, 1);

  a_splim = sfra(dv, R_SPLIM);
  a_acc[0] = sfra(dv, R_ACCAL);
  a_pcl = sfra(dv, R_PCL); a_pch = sfra(dv, R_PCH);
  a_tblpag = sfra(dv, R_TBLPAG); a_psvpag = sfra(dv, R_PSVPAG);
  a_dsrpag = sfra(dv, R_DSRPAG); a_dswpag = sfra(dv, R_DSWPAG);
  a_rcount = sfra(dv, R_RCOUNT); a_dcount = sfra(dv, R_DCOUNT);
  a_dostartl = sfra(dv, R_DOSTARTL); a_dostarth = sfra(dv, R_DOSTARTH);
  a_doendl = sfra(dv, R_DOENDL); a_doendh = sfra(dv, R_DOENDH);
  a_sr = sfra(dv, R_SR); a_corcon = sfra(dv, R_CORCON); a_modcon = sfra(dv, R_MODCON);
  a_xmodsrt = sfra(dv, R_XMODSRT); a_xmodend = sfra(dv, R_XMODEND);
  a_ymodsrt = sfra(dv, R_YMODSRT); a_ymodend = sfra(dv, R_YMODEND);
  a_xbrev = sfra(dv, R_XBREV); a_disicnt = sfra(dv, R_DISICNT);
  a_tmr1 = sfra(dv, R_TMR1); a_pr1 = sfra(dv, R_PR1); a_t1con = sfra(dv, R_T1CON);

  uint32_t ramend = (uint32_t)dv->ram_end;
  dmsize = (ramend > 0x10000 ? ramend : 0x10000) + 4;
  dm = calloc(dmsize, 1);
  attr = malloc(dmsize);
  memset(attr, A_UNIMPL, dmsize);
  uint32_t sfrend = (uint32_t)dv->sfr_end;
  /* SFR space */
  for (uint32_t a = 0; a < sfrend && a < dmsize; a++) {
    if (a < dv->core_sfr_end) attr[a] = 0;
    else if (a >= dv->periph_sfr_begin) attr[a] = (core != CORE_CLASSIC) ? A_SFRX : 0;
  }
  for (uint32_t a = 0; a < 0x20; a++) attr[a] = A_WREG;
  /* RAM */
  sp_low = 0xFFFFFFFF;
  for (int i = 0; i < dv->nram; i++) {
    for (uint32_t a = (uint32_t)dv->ram[i].begin; a < dv->ram[i].end && a < dmsize; a++) attr[a] = A_UNINIT;
    if (dv->ram[i].begin < sp_low) sp_low = (uint32_t)dv->ram[i].begin;
  }
  if (dv->ram_end > dv->ram[0].end && dv->nram) {
    /* RAM implied by xend/eds beyond the listed sectors */
    for (uint32_t a = (uint32_t)dv->ram[0].begin; a < ramend && a < dmsize; a++)
      if (attr[a] == A_UNIMPL && a >= sfrend) attr[a] = A_UNINIT;
  }
  /* special registers */
  uint32_t spec[] = {a_sr, a_corcon, a_dsrpag, a_dswpag, a_tblpag, a_psvpag, a_splim, a_tmr1, a_t1con, a_pcl, a_pch};
  for (size_t i = 0; i < sizeof spec / sizeof spec[0]; i++)
    if (spec[i]) { attr[spec[i]] |= A_SPECIAL; attr[spec[i] + 1] |= A_SPECIAL; attr[spec[i]] &= ~A_UNIMPL; attr[spec[i] + 1] &= ~A_UNIMPL; }
  if (a_acc[0]) for (uint32_t a = a_acc[0]; a < a_acc[0] + 12; a++) attr[a] = (attr[a] & ~A_UNIMPL) | A_SPECIAL;
  /* POR values */
  for (unsigned i = 0; i < dv->por_count; i++) {
    const sfr_por_t *p = &sfr_por[dv->por_first + i];
    if (p->addr + 1 < dmsize) WR16(p->addr) = p->por;
  }
  for (unsigned i = 0; i < dv->core_count; i++) {
    const core_sfr_t *c = &core_sfr[dv->core_first + i];
    if (c->addr + 1 < dmsize) WR16(c->addr) = c->por;
  }
  corcon = a_corcon ? WR16(a_corcon) : 0;
  sr = 0;
  winit = 1u << 15;
  if (W[15] == 0 || W[15] < sp_low) W[15] = (uint16_t)sp_low;
  if (eds) { if (!(WR16(a_dsrpag) & 0x3FF)) WR16(a_dsrpag) = 1; if (!(WR16(a_dswpag) & 0x1FF)) WR16(a_dswpag) = 1; }
  if (sp_low == 0xFFFFFFFF) sp_low = 0x800;
  update_sfa();
  return 1;
}
