/*
 * Generates src/generated/cc_constants.js directly from cheri-compressed-cap
 * C headers so JavaScript never duplicates bit-field positions, permission
 * masks, OType enums, RV32Y compressed AP tables, or max/null encodings.
 */

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "cheri_compressed_cap.h"

#define F_HI(PREFIX, NAME) ((int)(PREFIX##_FIELD_##NAME##_LAST))
#define F_LO(PREFIX, NAME) ((int)(PREFIX##_FIELD_##NAME##_START))
#define PRINT_FIELD(PREFIX, NAME, XLEN, KEY) \
  printf("      %s: { hi: %d, lo: %d },\n", KEY, F_HI(PREFIX, NAME), F_LO(PREFIX, NAME))

static int perm_bit_index(uint32_t mask) {
  int idx = 0;
  while (mask > 1u) {
    mask >>= 1;
    idx++;
  }
  return idx;
}

static void print_rv32y_ap_table_for_lv(unsigned lvbits) {
  printf("  %u: [\n", lvbits);
  for (uint32_t apm = 0; apm < 32; apm++) {
    uint32_t pesbt = apm << CC64R_FIELD_AP_M_START;
    cc64r_cap_t cap;
    cc64r_decompress_raw_ext(pesbt, 0, false, lvbits, &cap);
    bool valid = cc64r_has_valid_permissions_encoding(&cap);
    uint32_t perms = cc64r_get_all_permissions(&cap) & CC64R_PERMS_ALL;
    unsigned q = (apm >> 3) & 3u;
    unsigned f = apm & 7u;
    int mode = (valid && (perms & CC64R_PERM_EXECUTE)) ? (int)cc64r_get_execution_mode(&cap) : -1;
    printf("    { raw: 0x%02x, quadrant: %u, field: %u, valid: %s, perms: 0x%x, mode: %s },\n",
           apm, q, f, valid ? "true" : "false", perms,
           mode < 0 ? "null" : (mode == 0 ? "0" : "1"));
  }
  printf("  ],\n");
}

int main(void) {
  printf("// AUTO-GENERATED from cheri-compressed-cap C headers by wasm/gen_constants.c.\n");
  printf("// Do not edit by hand; regenerate with `make wasm`.\n\n");

  printf("export const CC128_MEM_XOR_MASK = 0x%" PRIx64 "n;\n\n", (uint64_t)CC128_MEM_XOR_MASK);

  printf("export const RVY_PERM_BITS = Object.freeze({\n");
  printf("  W: 0x%x,\n", CC128R_PERM_WRITE);
  printf("  LM: 0x%x,\n", CC128R_PERM_LOAD_MUTABLE);
  printf("  LG: 0x%x,\n", CC128R_PERM_ELEVATE_LEVEL);
  printf("  SL: 0x%x,\n", CC128R_PERM_STORE_LEVEL);
  printf("  G: 0x%x,\n", CC128R_PERM_LEVEL);
  printf("  C: 0x%x,\n", CC128R_PERM_CAPABILITY);
  printf("  ASR: 0x%x,\n", CC128R_PERM_ACCESS_SYS_REGS);
  printf("  X: 0x%x,\n", CC128R_PERM_EXECUTE);
  printf("  R: 0x%x,\n", CC128R_PERM_READ);
  printf("});\n\n");

  printf("export const CC128_PERM_BITS = Object.freeze([\n");
  printf("  { key: 'G', name: 'Global', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128_PERM_GLOBAL), CC128_PERM_GLOBAL);
  printf("  { key: 'X', name: 'Execute', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128_PERM_EXECUTE), CC128_PERM_EXECUTE);
  printf("  { key: 'R', name: 'Load', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128_PERM_LOAD), CC128_PERM_LOAD);
  printf("  { key: 'W', name: 'Store', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128_PERM_STORE), CC128_PERM_STORE);
  printf("  { key: 'LC', name: 'Load Cap', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128_PERM_LOAD_CAP), CC128_PERM_LOAD_CAP);
  printf("  { key: 'SC', name: 'Store Cap', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128_PERM_STORE_CAP), CC128_PERM_STORE_CAP);
  printf("  { key: 'SL', name: 'Store Local', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128_PERM_STORE_LOCAL), CC128_PERM_STORE_LOCAL);
  printf("  { key: 'Seal', name: 'Seal', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128_PERM_SEAL), CC128_PERM_SEAL);
  printf("  { key: 'CInv', name: 'CInvoke', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128_PERM_CINVOKE), CC128_PERM_CINVOKE);
  printf("  { key: 'Unseal', name: 'Unseal', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128_PERM_UNSEAL), CC128_PERM_UNSEAL);
  printf("  { key: 'ASR', name: 'ASR', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128_PERM_ACCESS_SYS_REGS), CC128_PERM_ACCESS_SYS_REGS);
  printf("  { key: 'SetCID', name: 'SetCID', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128_PERM_SETCID), CC128_PERM_SETCID);
  printf("]);\n\n");

  printf("export const CC128M_PERM_BITS = Object.freeze([\n");
  printf("  { key: 'R', name: 'Load (R)', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_LOAD), CC128M_PERM_LOAD);
  printf("  { key: 'W', name: 'Store (W)', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_STORE), CC128M_PERM_STORE);
  printf("  { key: 'X', name: 'Execute (X)', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_EXECUTE), CC128M_PERM_EXECUTE);
  printf("  { key: 'LC', name: 'Load Cap', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_LOAD_CAP), CC128M_PERM_LOAD_CAP);
  printf("  { key: 'SC', name: 'Store Cap', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_STORE_CAP), CC128M_PERM_STORE_CAP);
  printf("  { key: 'SL', name: 'Store Local', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_STORE_LOCAL), CC128M_PERM_STORE_LOCAL);
  printf("  { key: 'Seal', name: 'Seal', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_SEAL), CC128M_PERM_SEAL);
  printf("  { key: 'Unseal', name: 'Unseal', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_UNSEAL), CC128M_PERM_UNSEAL);
  printf("  { key: 'Sys', name: 'System', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_SYSTEM), CC128M_PERM_SYSTEM);
  printf("  { key: 'BSP', name: 'BSP', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_BRANCH_SEALED_PAIR), CC128M_PERM_BRANCH_SEALED_PAIR);
  printf("  { key: 'SetCID', name: 'SetCID', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_SETCID), CC128M_PERM_SETCID);
  printf("  { key: 'ML', name: 'MutLoad', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_MUTABLE_LOAD), CC128M_PERM_MUTABLE_LOAD);
  for (int u = 3; u >= 0; u--) {
    int bit = CC128M_UPERMS_SHFT + u;
    printf("  { key: 'U%d', name: 'User[%d]', bit: %d, mask: 0x%x },\n", u, u, bit, 1u << bit);
  }
  printf("  { key: 'Exec', name: 'Executive', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_EXECUTIVE), CC128M_PERM_EXECUTIVE);
  printf("  { key: 'G', name: 'Global', bit: %d, mask: 0x%x },\n", perm_bit_index(CC128M_PERM_GLOBAL), CC128M_PERM_GLOBAL);
  printf("]);\n\n");

  printf("export const OTYPES = Object.freeze({\n");
  printf("  rv64y: { UNSEALED: 0x%x, SENTRY: 0x%x },\n", CC128R_OTYPE_UNSEALED, CC128R_OTYPE_SENTRY);
  printf("  rv32y: { UNSEALED: 0x%x, SENTRY: 0x%x },\n", CC64R_OTYPE_UNSEALED, CC64R_OTYPE_SENTRY);
  printf("  cc128: { UNSEALED: 0x%x, SENTRY: 0x%x, INDIRECT_PAIR: 0x%x, INDIRECT_SENTRY: 0x%x, MIN_RESERVED: 0x%x, MAX_REPRESENTABLE: 0x%x },\n",
         CC128_OTYPE_UNSEALED, CC128_OTYPE_SENTRY, CC128_OTYPE_INDIRECT_PAIR,
         CC128_OTYPE_INDIRECT_SENTRY, CC128_MIN_RESERVED_OTYPE, CC128_MAX_REPRESENTABLE_OTYPE);
  printf("  cc128m: { UNSEALED: 0x%x, SENTRY: 0x%x, LOAD_PAIR_BRANCH: 0x%x, LOAD_BRANCH: 0x%x },\n",
         CC128M_OTYPE_UNSEALED, CC128M_OTYPE_SENTRY, CC128M_OTYPE_LOAD_PAIR_BRANCH, CC128M_OTYPE_LOAD_BRANCH);
  printf("});\n\n");

  /* Compute canonical infinite & null PESBT directly via C constructors */
  cc128r_cap_t inf64_lv0 = cc128r_make_max_perms_cap_ext(0, 0, CC128R_MAX_TOP, CC128R_MODE_CAP, 0);
  cc128r_cap_t inf64_lv1 = cc128r_make_max_perms_cap_ext(0, 0, CC128R_MAX_TOP, CC128R_MODE_CAP, 1);
  cc64r_cap_t inf32_lv0 = cc64r_make_max_perms_cap_ext(0, 0, CC64R_MAX_TOP, CC64R_MODE_CAP, 0);
  cc64r_cap_t inf32_lv1 = cc64r_make_max_perms_cap_ext(0, 0, CC64R_MAX_TOP, CC64R_MODE_CAP, 1);
  cc128_cap_t inf128 = cc128_make_max_perms_cap(0, 0, CC128_MAX_TOP);
  cc128m_cap_t inf128m = cc128m_make_max_perms_cap(0, 0, CC128M_MAX_TOP);

  printf("export const FORMATS = Object.freeze({\n");

  /* RV64Y */
  printf("  rv64y: {\n");
  printf("    id: 'rv64y', name: 'RV64Y (128-bit)', capBits: 128, xlen: 64, hexDigits: 16,\n");
  printf("    mw: %u, ew: %u, maxE: %u, maxEncodableE: %u,\n",
         (unsigned)CC128R_MANTISSA_WIDTH,
         (unsigned)(CC128R_FIELD_EXPONENT_LOW_PART_SIZE + CC128R_FIELD_EXPONENT_HIGH_PART_SIZE),
         (unsigned)CC128R_MAX_EXPONENT, (unsigned)CC128R_MAX_EXPONENT);
  printf("    addrMask: (1n << 64n) - 1n, maxTop: 1n << 64n, metaMask: (1n << 64n) - 1n,\n");
  printf("    memXorMask: 0x%" PRIx64 "n, ebtMask: 0x%" PRIx64 "n, nullMeta: 0x%" PRIx64 "n,\n",
         (uint64_t)CC128R_MEM_XOR_MASK, (uint64_t)CC128R_FIELD_EBT_MASK64, (uint64_t)CC128R_NULL_PESBT);
  printf("    infiniteMeta: { 0: 0x%" PRIx64 "n, 1: 0x%" PRIx64 "n },\n",
         (uint64_t)inf64_lv0.cr_pesbt, (uint64_t)inf64_lv1.cr_pesbt);
  printf("    fields: {\n");
  PRINT_FIELD(CC128R, SDP, 64, "SDP");
  PRINT_FIELD(CC128R, RESERVED1, 64, "RESERVED1");
  PRINT_FIELD(CC128R, AP, 64, "AP");
  PRINT_FIELD(CC128R, MODE, 64, "MODE");
  PRINT_FIELD(CC128R, LEVEL, 64, "LEVEL");
  PRINT_FIELD(CC128R, RESERVED0, 64, "RESERVED0");
  PRINT_FIELD(CC128R, OTYPE, 64, "OTYPE");
  PRINT_FIELD(CC128R, EXPONENT_FORMAT, 64, "EF");
  PRINT_FIELD(CC128R, EXP_ZERO_TOP, 64, "EXP_ZERO_TOP");
  PRINT_FIELD(CC128R, EXP_ZERO_BOTTOM, 64, "EXP_ZERO_BOTTOM");
  PRINT_FIELD(CC128R, EXP_NONZERO_TOP, 64, "EXP_NONZERO_TOP");
  PRINT_FIELD(CC128R, EXPONENT_HIGH_PART, 64, "TE");
  PRINT_FIELD(CC128R, EXP_NONZERO_BOTTOM, 64, "EXP_NONZERO_BOTTOM");
  PRINT_FIELD(CC128R, EXPONENT_LOW_PART, 64, "BE");
  printf("    },\n  },\n");

  /* RV32Y */
  printf("  rv32y: {\n");
  printf("    id: 'rv32y', name: 'RV32Y (64-bit)', capBits: 64, xlen: 32, hexDigits: 8,\n");
  printf("    mw: %u, ew: %u, maxE: %u, maxEncodableE: %u,\n",
         (unsigned)CC64R_MANTISSA_WIDTH,
         (unsigned)(CC64R_FIELD_EXPONENT_LOW_PART_SIZE + CC64R_FIELD_EXPONENT_HIGH_PART_SIZE + 1),
         (unsigned)CC64R_MAX_EXPONENT, (unsigned)CC64R_MAX_EXPONENT);
  printf("    addrMask: (1n << 32n) - 1n, maxTop: 1n << 32n, metaMask: (1n << 32n) - 1n,\n");
  printf("    memXorMask: 0x%" PRIx32 "n, ebtMask: 0x%" PRIx32 "n, nullMeta: 0x%" PRIx32 "n,\n",
         (uint32_t)CC64R_MEM_XOR_MASK, (uint32_t)CC64R_FIELD_EBT_MASK64, (uint32_t)CC64R_NULL_PESBT);
  printf("    infiniteMeta: { 0: 0x%" PRIx32 "n, 1: 0x%" PRIx32 "n },\n",
         (uint32_t)inf32_lv0.cr_pesbt, (uint32_t)inf32_lv1.cr_pesbt);
  printf("    fields: {\n");
  PRINT_FIELD(CC64R, SDP, 32, "SDP");
  PRINT_FIELD(CC64R, AP_M, 32, "AP_M");
  PRINT_FIELD(CC64R, MODE, 32, "MODE");
  PRINT_FIELD(CC64R, LEVEL, 32, "LEVEL");
  PRINT_FIELD(CC64R, RESERVED1, 32, "RESERVED1");
  PRINT_FIELD(CC64R, RESERVED0, 32, "RESERVED0");
  PRINT_FIELD(CC64R, OTYPE, 32, "OTYPE");
  PRINT_FIELD(CC64R, EXPONENT_FORMAT, 32, "EF");
  PRINT_FIELD(CC64R, LEN_MSB, 32, "LEN_MSB");
  PRINT_FIELD(CC64R, EXP_ZERO_TOP, 32, "EXP_ZERO_TOP");
  PRINT_FIELD(CC64R, EXP_ZERO_BOTTOM, 32, "EXP_ZERO_BOTTOM");
  PRINT_FIELD(CC64R, EXP_NONZERO_TOP, 32, "EXP_NONZERO_TOP");
  PRINT_FIELD(CC64R, EXPONENT_HIGH_PART, 32, "TE");
  PRINT_FIELD(CC64R, EXP_NONZERO_BOTTOM, 32, "EXP_NONZERO_BOTTOM");
  PRINT_FIELD(CC64R, EXPONENT_LOW_PART, 32, "BE");
  printf("    },\n  },\n");

  /* CC128 */
  printf("  cc128: {\n");
  printf("    id: 'cc128', name: 'CHERI-128 (v9 / CC128)', capBits: 128, xlen: 64, hexDigits: 16,\n");
  printf("    mw: %u, ew: %u, maxE: %u, maxEncodableE: %u,\n",
         (unsigned)CC128_MANTISSA_WIDTH,
         (unsigned)(CC128_FIELD_EXPONENT_LOW_PART_SIZE + CC128_FIELD_EXPONENT_HIGH_PART_SIZE),
         (unsigned)CC128_MAX_EXPONENT, (unsigned)CC128_MAX_EXPONENT);
  printf("    addrMask: (1n << 64n) - 1n, maxTop: 1n << 64n, metaMask: (1n << 64n) - 1n,\n");
  printf("    memXorMask: 0x%" PRIx64 "n, ebtMask: 0x%" PRIx64 "n, nullMeta: 0x%" PRIx64 "n,\n",
         (uint64_t)CC128_MEM_XOR_MASK, (uint64_t)CC128_FIELD_EBT_MASK64, (uint64_t)CC128_NULL_PESBT);
  printf("    infiniteMeta: { 0: 0x%" PRIx64 "n, 1: 0x%" PRIx64 "n },\n",
         (uint64_t)inf128.cr_pesbt, (uint64_t)inf128.cr_pesbt);
  printf("    fields: {\n");
  PRINT_FIELD(CC128, UPERMS, 64, "UPERMS");
  PRINT_FIELD(CC128, HWPERMS, 64, "HWPERMS");
  PRINT_FIELD(CC128, RESERVED, 64, "RESERVED");
  PRINT_FIELD(CC128, FLAGS, 64, "FLAGS");
  PRINT_FIELD(CC128, OTYPE, 64, "OTYPE");
  PRINT_FIELD(CC128, INTERNAL_EXPONENT, 64, "IE");
  PRINT_FIELD(CC128, EXP_ZERO_TOP, 64, "EXP_ZERO_TOP");
  PRINT_FIELD(CC128, EXP_ZERO_BOTTOM, 64, "EXP_ZERO_BOTTOM");
  PRINT_FIELD(CC128, EXP_NONZERO_TOP, 64, "EXP_NONZERO_TOP");
  PRINT_FIELD(CC128, EXPONENT_HIGH_PART, 64, "TE");
  PRINT_FIELD(CC128, EXP_NONZERO_BOTTOM, 64, "EXP_NONZERO_BOTTOM");
  PRINT_FIELD(CC128, EXPONENT_LOW_PART, 64, "BE");
  printf("    },\n  },\n");

  /* Morello (CC128m) */
  printf("  cc128m: {\n");
  printf("    id: 'cc128m', name: 'Morello (CC128m)', capBits: 128, xlen: 64, hexDigits: 16,\n");
  printf("    mw: %u, ew: %u, maxE: %u, maxEncodableE: %u,\n",
         (unsigned)CC128M_MANTISSA_WIDTH, (unsigned)CC128M_EXPONENT_WIDTH,
         (unsigned)CC128M_MAX_EXPONENT, (unsigned)CC128M_MAX_ENCODABLE_EXPONENT);
  printf("    addrMask: (1n << 64n) - 1n, maxTop: 1n << 64n, metaMask: (1n << 64n) - 1n,\n");
  printf("    memXorMask: 0x%" PRIx64 "n, ebtMask: 0x%" PRIx64 "n, nullMeta: 0x%" PRIx64 "n,\n",
         (uint64_t)CC128M_MEM_XOR_MASK, (uint64_t)CC128M_FIELD_EBT_MASK64, (uint64_t)CC128M_NULL_PESBT);
  printf("    infiniteMeta: { 0: 0x%" PRIx64 "n, 1: 0x%" PRIx64 "n },\n",
         (uint64_t)inf128m.cr_pesbt, (uint64_t)inf128m.cr_pesbt);
  printf("    fields: {\n");
  PRINT_FIELD(CC128M, ALL_PERMS, 64, "ALL_PERMS");
  PRINT_FIELD(CC128M, UPERMS, 64, "UPERMS");
  PRINT_FIELD(CC128M, OTYPE, 64, "OTYPE");
  PRINT_FIELD(CC128M, EXPONENT_ZERO, 64, "IE");
  PRINT_FIELD(CC128M, EXP_ZERO_TOP, 64, "EXP_ZERO_TOP");
  PRINT_FIELD(CC128M, EXP_ZERO_BOTTOM, 64, "EXP_ZERO_BOTTOM");
  PRINT_FIELD(CC128M, EXP_NONZERO_TOP, 64, "EXP_NONZERO_TOP");
  PRINT_FIELD(CC128M, EXPONENT_HIGH_PART, 64, "TE");
  PRINT_FIELD(CC128M, EXP_NONZERO_BOTTOM, 64, "EXP_NONZERO_BOTTOM");
  PRINT_FIELD(CC128M, EXPONENT_LOW_PART, 64, "BE");
  printf("    },\n  },\n");

  printf("});\n\n");

  printf("export const RV32Y_AP_TABLE = Object.freeze({\n");
  print_rv32y_ap_table_for_lv(0);
  print_rv32y_ap_table_for_lv(1);
  printf("});\n");

  return 0;
}
