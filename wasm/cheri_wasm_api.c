/*
 * WebAssembly C API wrapping CHERI-Alliance/cheri-compressed-cap for ALL 4 formats:
 *   - cc128r (RV64Y - RISC-V CHERI Standard 128-bit)
 *   - cc64r  (RV32Y - RISC-V CHERI Standard  64-bit)
 *   - cc128  (CHERI-128 Concentrate / v9)
 *   - cc128m (Arm Morello)
 *
 * Plus upstreamable representable-range geometry helper (R_min, R_max, A, R, c_b, c_t).
 *
 * Build:
 *   ./wasm/build.sh
 */

#include <stdbool.h>
#include <stdint.h>
#include "cheri_compressed_cap.h"

__extension__ typedef unsigned __int128 u128_t;

#define WASM_EXPORT __attribute__((visibility("default")))

/*
 * Flat ABI struct read by JS from WASM linear memory (22 * 8 = 176 bytes).
 */
typedef struct {
  uint64_t base;          // [0]
  uint64_t top_lo;        // [1]  low 64 bits of top
  uint64_t top_hi;        // [2]  bit 64 of top (0 or 1)
  uint64_t length_lo;     // [3]  low 64 bits of length
  uint64_t length_hi;     // [4]  bit 64 of length (0 or 1)
  uint64_t addr;          // [5]  cursor / address
  uint64_t pesbt_raw;     // [6]  raw (un-XORed) pesbt
  uint64_t pesbt_mem;     // [7]  in-memory pesbt
  uint64_t rep_min;       // [8]  representable window lower bound
  uint64_t rep_max_lo;    // [9]  representable window upper bound (low 64)
  uint64_t rep_max_hi;    // [10] representable window upper bound (bit 64)
  uint64_t rep_span_lo;   // [11] representable span (low 64)
  uint64_t rep_span_hi;   // [12] representable span (bit 64)
  uint64_t cram;          // [13] alignment mask for length
  uint64_t crrl;          // [14] representable length
  uint64_t meta_fields;   // [15] E[7:0], IE[8], bounds_valid[9], tag[10], sealed[11], exact[12], noncanon_inf[13], level[14], has_reserved[15]
  uint64_t bt_fields;     // [16] B[15:0], T[31:16], A[47:32], R[63:48]
  uint64_t corr_fields;   // [17] cb(int8)[7:0], ct(int8)[15:8], flags_or_mode[23:16], l8_or_res[31:24], otype[63:32]
  uint64_t perms_fields;  // [18] all_perms[31:0] (or hwperms), uperms_or_sdp[63:32]
  uint64_t bounds_addr;   // [19] sign-extended 56-bit VA for Morello, or addr
  uint64_t ebt_out;       // [20] encoded EBT from compute_ebt
  uint64_t raw_ap_field;  // [21] raw AP / AP_M field bits for RVY
} cheri_wasm_result_t;

static cheri_wasm_result_t g_result;

WASM_EXPORT cheri_wasm_result_t *cheri_wasm_result_ptr(void) {
  return &g_result;
}

static inline uint64_t pack_meta(uint8_t E, bool IE, bool bounds_valid, bool tag, bool sealed,
                                 bool exact, bool noncanon_inf, uint32_t level, bool has_reserved,
                                 bool perms_valid) {
  return ((uint64_t)E) |
         ((uint64_t)(IE ? 1 : 0) << 8) |
         ((uint64_t)(bounds_valid ? 1 : 0) << 9) |
         ((uint64_t)(tag ? 1 : 0) << 10) |
         ((uint64_t)(sealed ? 1 : 0) << 11) |
         ((uint64_t)(exact ? 1 : 0) << 12) |
         ((uint64_t)(noncanon_inf ? 1 : 0) << 13) |
         ((uint64_t)(level ? 1 : 0) << 14) |
         ((uint64_t)(has_reserved ? 1 : 0) << 15) |
         ((uint64_t)(perms_valid ? 1 : 0) << 16);
}

/* Upstreamable helper: compute representable window [rep_min, rep_max) and A/R/cb/ct */
static void compute_rep_geometry(uint64_t bounds_addr, uint8_t E, uint16_t B, uint16_t T,
                                 uint32_t xlen, uint32_t mw, uint32_t r_shift, bool bounds_valid,
                                 cheri_wasm_result_t *out) {
  const uint64_t mw_mask = (1ULL << mw) - 1ULL;
  const uint64_t A = (E < xlen) ? ((bounds_addr >> E) & mw_mask) : 0ULL;
  const uint64_t R = (B - (1ULL << r_shift)) & mw_mask;
  const bool a_lt_r = A < R;
  const bool b_lt_r = B < R;
  const bool t_lt_r = T < R;
  const int8_t cb = (a_lt_r == b_lt_r) ? 0 : (b_lt_r ? 1 : -1);
  const int8_t ct = (a_lt_r == t_lt_r) ? 0 : (t_lt_r ? 1 : -1);

  out->bt_fields = ((uint64_t)(B & 0xffffu)) |
                   ((uint64_t)(T & 0xffffu) << 16) |
                   ((uint64_t)(A & 0xffffu) << 32) |
                   ((uint64_t)(R & 0xffffu) << 48);
  out->corr_fields = ((uint64_t)(uint8_t)cb) | ((uint64_t)(uint8_t)ct << 8);

  if (!bounds_valid) {
    out->rep_min = 0;
    out->rep_max_lo = 0;
    out->rep_max_hi = 0;
    out->rep_span_lo = 0;
    out->rep_span_hi = 0;
  } else if (E + mw >= xlen) {
    out->rep_min = 0;
    if (xlen == 32) {
      out->rep_max_lo = 1ULL << 32;
      out->rep_max_hi = 0;
      out->rep_span_lo = 1ULL << 32;
      out->rep_span_hi = 0;
    } else {
      out->rep_max_lo = 0;
      out->rep_max_hi = 1;
      out->rep_span_lo = 0;
      out->rep_span_hi = 1;
    }
  } else {
    const uint32_t top_shift = E + mw;
    const uint64_t span = 1ULL << top_shift;
    const uint64_t a_top = bounds_addr >> top_shift;
    const uint64_t r_top = a_lt_r ? (a_top - 1ULL) : a_top;
    const uint64_t rep_min = (r_top << top_shift) | (R << E);
    const u128_t rep_max = (u128_t)rep_min + (u128_t)span;
    out->rep_min = rep_min;
    out->rep_max_lo = (uint64_t)rep_max;
    out->rep_max_hi = (uint64_t)(rep_max >> 64);
    out->rep_span_lo = span;
    out->rep_span_hi = 0;
  }
}

/* ============================================================================
 * CC128R (RV64Y - RISC-V CHERI Standard 128-bit)
 * ============================================================================ */

static void fill_cc128r_result(const cc128r_cap_t *cap, bool exact) {
  struct cc128r_bounds_bits bb = cc128r_extract_bounds_bits(cap->cr_pesbt);
  cc128r_length_t top = cap->_cr_top;
  cc128r_length_t len = (top >= cap->cr_base) ? (top - cap->cr_base) : 0;

  g_result.base = cap->cr_base;
  g_result.top_lo = (uint64_t)top;
  g_result.top_hi = (uint64_t)(top >> 64);
  g_result.length_lo = (uint64_t)len;
  g_result.length_hi = (uint64_t)(len >> 64);
  g_result.addr = cap->_cr_cursor;
  g_result.pesbt_raw = cc128r_compress_raw(cap);
  g_result.pesbt_mem = cc128r_compress_mem(cap);
  g_result.bounds_addr = cap->_cr_cursor;
  g_result.cram = (len <= UINT64_MAX) ? cc128r_get_alignment_mask((uint64_t)len) : UINT64_MAX;
  g_result.crrl = (len <= UINT64_MAX) ? cc128r_get_representable_length((uint64_t)len) : 0;

  compute_rep_geometry(cap->_cr_cursor, bb.E, bb.B, bb.T,
                       64, CC128R_MANTISSA_WIDTH, CC128R_MANTISSA_WIDTH - 2,
                       cap->cr_bounds_valid, &g_result);

  uint32_t level = cc128r_get_level(cap);
  uint64_t ap = (cap->cr_pesbt >> 45) & 0xffULL;
  bool has_res = (cc128r_get_reserved(cap) != 0) || (cap->cr_lvbits == 0 && (ap & 0xc0ULL) != 0);
  bool perms_valid = cc128r_has_valid_permissions_encoding(cap);
  uint64_t decoded_perms = cc128r_decode_ap_m(cap);
  if (cap->cr_lvbits == 0) {
    decoded_perms &= ~(CC128R_PERM_ELEVATE_LEVEL | CC128R_PERM_STORE_LEVEL | CC128R_PERM_LEVEL);
  }
  uint64_t mode = (cap->cr_pesbt >> 44) & 1ULL;
  uint64_t sdp = (cap->cr_pesbt >> 60) & 0xfULL;

  g_result.meta_fields = pack_meta(bb.E, bb.IE, cap->cr_bounds_valid, cap->cr_tag,
                                   cc128r_is_cap_sealed(cap), exact, false, level, has_res,
                                   perms_valid);
  g_result.corr_fields |= (mode << 16) | ((uint64_t)cc128r_get_otype(cap) << 32);
  g_result.perms_fields = (decoded_perms & 0xffffffffULL) | (sdp << 32);
  g_result.raw_ap_field = ap;
}

WASM_EXPORT void cc128r_wasm_decode(uint64_t pesbt, uint64_t cursor, uint32_t tag, uint32_t lvbits) {
  cc128r_cap_t cap;
  cc128r_decompress_raw_ext(pesbt, cursor, tag != 0, lvbits ? 1 : 0, &cap);
  fill_cc128r_result(&cap, true);
}

WASM_EXPORT uint64_t cc128r_wasm_set_perms(uint64_t pesbt, uint64_t cursor, uint32_t tag, uint32_t lvbits,
                                           uint64_t req_perms) {
  cc128r_cap_t cap;
  cc128r_decompress_raw_ext(pesbt, cursor, tag != 0, lvbits ? 1 : 0, &cap);
  uint64_t sdp = (pesbt >> 60) & 0xfULL;
  uint64_t masked = (req_perms & CC128R_PERMS_MASK) | (sdp << CC128R_UPERMS_SHFT);
  if (cap.cr_lvbits == 0) {
    masked &= ~(CC128R_PERM_ELEVATE_LEVEL | CC128R_PERM_STORE_LEVEL | CC128R_PERM_LEVEL);
  }
  uint64_t legal = cc128r_legalize_permissions(&cap, masked);
  cc128r_set_permissions(&cap, legal);
  fill_cc128r_result(&cap, true);
  return cap.cr_pesbt;
}

WASM_EXPORT void cc128r_wasm_compute_bounds(uint64_t req_base, uint64_t req_len_lo, uint32_t req_len_hi, uint32_t lvbits) {
  cc128r_length_t req_len = ((cc128r_length_t)req_len_hi << 64) | req_len_lo;
  cc128r_length_t req_top = (cc128r_length_t)req_base + req_len;
  if (req_top > CC128R_MAX_TOP) req_top = CC128R_MAX_TOP;
  uint64_t align_mask = 0;
  bool exact = false;
  uint32_t ebt = cc128r_compute_ebt(req_base, req_top, &align_mask, &exact);
  cc128r_cap_t cap;
  cc128r_decompress_raw_ext((uint64_t)ebt, req_base, true, lvbits ? 1 : 0, &cap);
  fill_cc128r_result(&cap, exact);
  g_result.ebt_out = ebt;
  g_result.cram = (req_len <= UINT64_MAX) ? cc128r_get_alignment_mask(req_len_lo) : UINT64_MAX;
  g_result.crrl = (req_len <= UINT64_MAX) ? cc128r_get_representable_length(req_len_lo) : 0;
}

WASM_EXPORT uint32_t cc128r_wasm_is_representable(uint64_t pesbt, uint64_t cur_addr, uint64_t new_addr, uint32_t lvbits) {
  cc128r_cap_t cap;
  cc128r_decompress_raw_ext(pesbt, cur_addr, true, lvbits ? 1 : 0, &cap);
  return cc128r_is_representable_with_addr(&cap, new_addr, true) ? 1u : 0u;
}

/* ============================================================================
 * CC64R (RV32Y - RISC-V CHERI Standard 64-bit)
 * ============================================================================ */

static void fill_cc64r_result(const cc64r_cap_t *cap, bool exact) {
  struct cc64r_bounds_bits bb = cc64r_extract_bounds_bits(cap->cr_pesbt);
  cc64r_length_t top = cap->_cr_top;
  cc64r_length_t len = (top >= cap->cr_base) ? (top - cap->cr_base) : 0;

  g_result.base = cap->cr_base;
  g_result.top_lo = (uint64_t)top;
  g_result.top_hi = 0;
  g_result.length_lo = (uint64_t)len;
  g_result.length_hi = 0;
  g_result.addr = cap->_cr_cursor;
  g_result.pesbt_raw = cc64r_compress_raw(cap);
  g_result.pesbt_mem = cc64r_compress_mem(cap);
  g_result.bounds_addr = cap->_cr_cursor;
  g_result.cram = (len <= UINT32_MAX) ? cc64r_get_alignment_mask((uint32_t)len) : UINT32_MAX;
  g_result.crrl = (len <= UINT32_MAX) ? cc64r_get_representable_length((uint32_t)len) : (1ULL << 32);

  compute_rep_geometry(cap->_cr_cursor, bb.E, bb.B, bb.T,
                       32, CC64R_MANTISSA_WIDTH, CC64R_MANTISSA_WIDTH - 2,
                       cap->cr_bounds_valid, &g_result);

  uint32_t level = cc64r_get_level(cap);
  bool has_res = cc64r_get_reserved(cap) != 0;
  bool perms_valid = cc64r_has_valid_permissions_encoding(cap);
  uint32_t apm = (cap->cr_pesbt >> 25) & 0x1fu;
  uint32_t sdp = (cap->cr_pesbt >> 30) & 0x3u;
  uint32_t le = (cap->cr_pesbt >> 18) & 1u;
  uint32_t decoded_perms = cc64r_decode_ap_m(cap);
  if (cap->cr_lvbits == 0) {
    decoded_perms &= ~(CC64R_PERM_ELEVATE_LEVEL | CC64R_PERM_STORE_LEVEL | CC64R_PERM_LEVEL);
  }
  uint32_t mode = (decoded_perms & CC64R_PERM_EXECUTE) ? (apm & 1u) : 0u;

  g_result.meta_fields = pack_meta(bb.E, bb.IE, cap->cr_bounds_valid, cap->cr_tag,
                                   cc64r_is_cap_sealed(cap), exact, false, level, has_res,
                                   perms_valid);
  g_result.corr_fields |= ((uint64_t)mode << 16) | ((uint64_t)le << 24) |
                          ((uint64_t)cc64r_get_otype(cap) << 32);
  g_result.perms_fields = ((uint64_t)decoded_perms) | ((uint64_t)sdp << 32);
  g_result.raw_ap_field = apm;
}

WASM_EXPORT void cc64r_wasm_decode(uint32_t pesbt, uint32_t cursor, uint32_t tag, uint32_t lvbits) {
  cc64r_cap_t cap;
  cc64r_decompress_raw_ext(pesbt, cursor, tag != 0, lvbits ? 1 : 0, &cap);
  fill_cc64r_result(&cap, true);
}

WASM_EXPORT uint32_t cc64r_wasm_set_perms(uint32_t pesbt, uint32_t cursor, uint32_t tag, uint32_t lvbits,
                                          uint32_t req_perms) {
  cc64r_cap_t cap;
  cc64r_decompress_raw_ext(pesbt, cursor, tag != 0, lvbits ? 1 : 0, &cap);
  uint32_t sdp = (pesbt >> 30) & 0x3u;
  uint32_t masked = (req_perms & CC64R_PERMS_MASK) | (sdp << CC64R_UPERMS_SHFT);
  if (cap.cr_lvbits == 0) {
    masked &= ~(CC64R_PERM_ELEVATE_LEVEL | CC64R_PERM_STORE_LEVEL | CC64R_PERM_LEVEL);
  }
  uint32_t legal = cc64r_legalize_permissions(&cap, masked);
  cc64r_set_permissions(&cap, legal);
  fill_cc64r_result(&cap, true);
  return cap.cr_pesbt;
}

WASM_EXPORT void cc64r_wasm_compute_bounds(uint32_t req_base, uint64_t req_len, uint32_t lvbits) {
  cc64r_length_t req_top = (cc64r_length_t)req_base + req_len;
  if (req_top > CC64R_MAX_TOP) req_top = CC64R_MAX_TOP;
  uint32_t align_mask = 0;
  bool exact = false;
  uint32_t ebt = cc64r_compute_ebt(req_base, req_top, &align_mask, &exact);
  cc64r_cap_t cap;
  cc64r_decompress_raw_ext(ebt, req_base, true, lvbits ? 1 : 0, &cap);
  fill_cc64r_result(&cap, exact);
  g_result.ebt_out = ebt;
  g_result.cram = (req_len <= UINT32_MAX) ? cc64r_get_alignment_mask((uint32_t)req_len) : UINT32_MAX;
  g_result.crrl = (req_len <= UINT32_MAX) ? cc64r_get_representable_length((uint32_t)req_len) : (1ULL << 32);
}

WASM_EXPORT uint32_t cc64r_wasm_is_representable(uint32_t pesbt, uint32_t cur_addr, uint32_t new_addr, uint32_t lvbits) {
  cc64r_cap_t cap;
  cc64r_decompress_raw_ext(pesbt, cur_addr, true, lvbits ? 1 : 0, &cap);
  return cc64r_is_representable_with_addr(&cap, new_addr, true) ? 1u : 0u;
}

/* ============================================================================
 * CC128 (CHERI-128 Concentrate / v9)
 * ============================================================================ */

static void fill_cc128_result(const cc128_cap_t *cap, bool exact) {
  struct cc128_bounds_bits bb = cc128_extract_bounds_bits(cap->cr_pesbt);
  cc128_length_t top = cap->_cr_top;
  cc128_length_t len = (top >= cap->cr_base) ? (top - cap->cr_base) : 0;

  g_result.base = cap->cr_base;
  g_result.top_lo = (uint64_t)top;
  g_result.top_hi = (uint64_t)(top >> 64);
  g_result.length_lo = (uint64_t)len;
  g_result.length_hi = (uint64_t)(len >> 64);
  g_result.addr = cap->_cr_cursor;
  g_result.pesbt_raw = cc128_compress_raw(cap);
  g_result.pesbt_mem = cc128_compress_mem(cap);
  g_result.bounds_addr = cap->_cr_cursor;
  g_result.cram = (len <= UINT64_MAX) ? cc128_get_alignment_mask((uint64_t)len) : UINT64_MAX;
  g_result.crrl = (len <= UINT64_MAX) ? cc128_get_representable_length((uint64_t)len) : 0;

  compute_rep_geometry(cap->_cr_cursor, bb.E, bb.B, bb.T,
                       64, CC128_MANTISSA_WIDTH, CC128_MANTISSA_WIDTH - 3,
                       cap->cr_bounds_valid, &g_result);

  uint64_t res = cc128_get_reserved(cap);
  g_result.meta_fields = pack_meta(bb.E, bb.IE, cap->cr_bounds_valid, cap->cr_tag,
                                   cc128_is_cap_sealed(cap), exact, false, 1, res != 0, true);
  g_result.corr_fields |= ((uint64_t)cc128_get_flags(cap) << 16) |
                          ((uint64_t)(res & 0xffu) << 24) |
                          ((uint64_t)cc128_get_otype(cap) << 32);
  g_result.perms_fields = ((uint64_t)(cap->cr_pesbt >> 48) & 0xfffULL) |
                          (((uint64_t)(cap->cr_pesbt >> 60) & 0xfULL) << 32);
  g_result.raw_ap_field = (cap->cr_pesbt >> 48) & 0xffffULL;
}

WASM_EXPORT void cc128_wasm_decode(uint64_t pesbt, uint64_t cursor, uint32_t tag, uint32_t is_mem_xor) {
  cc128_cap_t cap;
  if (is_mem_xor) cc128_decompress_mem(pesbt, cursor, tag != 0, &cap);
  else cc128_decompress_raw(pesbt, cursor, tag != 0, &cap);
  fill_cc128_result(&cap, true);
}

WASM_EXPORT void cc128_wasm_compute_bounds(uint64_t req_base, uint64_t req_len_lo, uint32_t req_len_hi) {
  cc128_length_t req_len = ((cc128_length_t)req_len_hi << 64) | req_len_lo;
  cc128_length_t req_top = (cc128_length_t)req_base + req_len;
  if (req_top > CC128_MAX_TOP) req_top = CC128_MAX_TOP;
  uint64_t align_mask = 0;
  bool exact = false;
  uint32_t ebt = cc128_compute_ebt(req_base, req_top, &align_mask, &exact);
  uint64_t pesbt = (CC128_MEM_XOR_MASK & ~CC128_FIELD_EBT_MASK64) | (uint64_t)ebt;
  cc128_cap_t cap;
  cc128_decompress_raw(pesbt, req_base, true, &cap);
  fill_cc128_result(&cap, exact);
  g_result.ebt_out = ebt;
  g_result.cram = (req_len <= UINT64_MAX) ? cc128_get_alignment_mask(req_len_lo) : UINT64_MAX;
  g_result.crrl = (req_len <= UINT64_MAX) ? cc128_get_representable_length(req_len_lo) : 0;
}

WASM_EXPORT uint32_t cc128_wasm_is_representable(uint64_t pesbt_raw, uint64_t cur_addr, uint64_t new_addr) {
  cc128_cap_t cap;
  cc128_decompress_raw(pesbt_raw, cur_addr, true, &cap);
  return cc128_is_representable_with_addr(&cap, new_addr, true) ? 1u : 0u;
}

/* ============================================================================
 * CC128M (Arm Morello)
 * ============================================================================ */

static void fill_cc128m_result(const cc128m_cap_t *cap, bool exact) {
  struct cc128m_bounds_bits bb = cc128m_extract_bounds_bits(cap->cr_pesbt);
  cc128m_length_t top = cap->_cr_top;
  cc128m_length_t len = (top >= cap->cr_base) ? (top - cap->cr_base) : 0;
  uint64_t baddr = cc128m_cap_bounds_address(cap->_cr_cursor);
  uint64_t pesbt_mem = cc128m_compress_mem(cap);

  bool noncanon_inf = false;
  if (bb.IE && bb.E == CC128M_MAX_ENCODABLE_EXPONENT) {
    uint64_t b_hi = (pesbt_mem >> 3) & 0x1fffULL;
    uint64_t t_hi = (pesbt_mem >> 19) & 0x7ffULL;
    noncanon_inf = (b_hi != 0 || t_hi != 0);
  }

  g_result.base = cap->cr_base;
  g_result.top_lo = (uint64_t)top;
  g_result.top_hi = (uint64_t)(top >> 64);
  g_result.length_lo = (uint64_t)len;
  g_result.length_hi = (uint64_t)(len >> 64);
  g_result.addr = cap->_cr_cursor;
  g_result.pesbt_raw = cc128m_compress_raw(cap);
  g_result.pesbt_mem = pesbt_mem;
  g_result.bounds_addr = baddr;
  g_result.cram = (len <= UINT64_MAX) ? cc128m_get_alignment_mask((uint64_t)len) : UINT64_MAX;
  g_result.crrl = (len <= UINT64_MAX) ? cc128m_get_representable_length((uint64_t)len) : 0;

  compute_rep_geometry(baddr, bb.E, bb.B, bb.T,
                       64, CC128M_MANTISSA_WIDTH, CC128M_MANTISSA_WIDTH - 3,
                       cap->cr_bounds_valid, &g_result);

  uint8_t tbi_flags = (uint8_t)(cap->_cr_cursor >> 56);
  uint64_t perms_all = (cap->cr_pesbt >> 46) & 0x3ffffULL;
  g_result.meta_fields = pack_meta(bb.E, bb.IE, cap->cr_bounds_valid, cap->cr_tag,
                                   cc128m_is_cap_sealed(cap), exact, noncanon_inf, 1, false, true);
  g_result.corr_fields |= ((uint64_t)tbi_flags << 16) |
                          ((uint64_t)cc128m_get_otype(cap) << 32);
  g_result.perms_fields = perms_all;
  g_result.raw_ap_field = perms_all;
}

WASM_EXPORT void cc128m_wasm_decode(uint64_t pesbt_mem, uint64_t cursor, uint32_t tag) {
  cc128m_cap_t cap;
  cc128m_decompress_mem(pesbt_mem, cursor, tag != 0, &cap);
  fill_cc128m_result(&cap, true);
}

WASM_EXPORT void cc128m_wasm_compute_bounds(uint64_t req_base, uint64_t req_len_lo, uint32_t req_len_hi) {
  uint64_t baddr = cc128m_cap_bounds_address(req_base);
  cc128m_length_t req_len = ((cc128m_length_t)req_len_hi << 64) | req_len_lo;
  cc128m_length_t req_top = (cc128m_length_t)baddr + req_len;
  if (req_top > CC128M_MAX_TOP) req_top = CC128M_MAX_TOP;
  uint64_t align_mask = 0;
  bool exact = false;
  uint32_t ebt = cc128m_compute_ebt(baddr, req_top, &align_mask, &exact);
  cc128m_cap_t cap;
  cc128m_decompress_raw((uint64_t)ebt, req_base, true, &cap);
  fill_cc128m_result(&cap, exact);
  g_result.ebt_out = cc128m_compress_mem(&cap) & ((1ULL << 31) - 1ULL);
  g_result.cram = (req_len <= UINT64_MAX) ? cc128m_get_alignment_mask(req_len_lo) : UINT64_MAX;
  g_result.crrl = (req_len <= UINT64_MAX) ? cc128m_get_representable_length(req_len_lo) : 0;
}

WASM_EXPORT uint32_t cc128m_wasm_is_representable(uint64_t pesbt_mem, uint64_t cur_addr, uint64_t new_addr) {
  cc128m_cap_t cap;
  cc128m_decompress_mem(pesbt_mem, cur_addr, true, &cap);
  return cc128m_is_representable_with_addr(&cap, new_addr, true) ? 1u : 0u;
}
