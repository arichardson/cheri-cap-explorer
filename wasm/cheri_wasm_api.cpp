/*
 * Freestanding C++17 WebAssembly bridge wrapping CHERI-Alliance/cheri-compressed-cap
 * for RV64Y (cc128r), RV32Y (cc64r), CHERI-128 (cc128), and Arm Morello (cc128m).
 *
 * Exports unified format-dispatched capability operations plus embedded JSON
 * metadata generated directly from the library headers via LS_SPECIAL_OTYPES
 * and CompressedCap* constexpr constants.
 */

#include <stddef.h>
#include <stdint.h>

#include "cheri_compressed_cap.h"

#define WASM_EXPORT __attribute__((visibility("default")))

extern "C" {
void* memset(void* dst, int c, size_t n) {
    unsigned char* p = static_cast<unsigned char*>(dst);
    for (size_t i = 0; i < n; i++) {
        p[i] = static_cast<unsigned char>(c);
    }
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) {
    unsigned char* d = static_cast<unsigned char*>(dst);
    const unsigned char* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
    }
    return dst;
}
} // extern "C"

enum CcFormat : uint32_t {
    CC_FMT_RV64Y = 0,
    CC_FMT_RV32Y = 1,
    CC_FMT_CC128 = 2,
    CC_FMT_CC128M = 3,
};

enum CcStatus : uint32_t {
    CC_STATUS_OK = 0,
    CC_STATUS_SEALED = 1,
    CC_STATUS_MALFORMED = 2,
    CC_STATUS_MORELLO_SIGN_CHANGE = 3,
    CC_STATUS_UNREPRESENTABLE = 4,
    CC_STATUS_MONOTONICITY = 5,
    CC_STATUS_INEXACT = 6,
    CC_STATUS_NO_EXEC = 7,
    CC_STATUS_ALREADY_SEALED = 8,
    CC_STATUS_MORELLO_TBI_BOUND = 9,
};

/*
 * Flat ABI struct read by JS from WASM linear memory (23 * 8 = 184 bytes).
 */
struct CheriWasmResult {
    uint64_t base;         // [0]
    uint64_t top_lo;       // [1]
    uint64_t top_hi;       // [2]
    uint64_t length_lo;    // [3]
    uint64_t length_hi;    // [4]
    uint64_t addr;         // [5]
    uint64_t pesbt_raw;    // [6]
    uint64_t pesbt_mem;    // [7]
    uint64_t rep_min;      // [8]
    uint64_t rep_max_lo;   // [9]
    uint64_t rep_max_hi;   // [10]
    uint64_t rep_span_lo;  // [11]
    uint64_t rep_span_hi;  // [12]
    uint64_t cram;         // [13]
    uint64_t crrl;         // [14]
    uint64_t meta_fields;  // [15] E[7:0], IE[8], bounds_valid[9], tag[10], sealed[11], exact[12],
                           //      noncanon_inf[13], level[14], has_reserved[15], perms_valid[16],
                           //      align_bits[23:17], l_cout[24], l_msb[25]
    uint64_t bt_fields;    // [16] B[15:0], T[31:16], A[47:32], R[63:48]
    uint64_t corr_fields;  // [17] cb(i8)[7:0], ct(i8)[15:8], mode_or_tbi[23:16], l8_or_res[31:24], otype[63:32]
    uint64_t perms_fields; // [18] hwperms[31:0], swperms[63:32]
    uint64_t bounds_addr;  // [19] sign-extended 56-bit VA for Morello, or addr
    uint64_t ebt_out;      // [20] encoded EBT from compute_bounds
    uint64_t raw_ap_field; // [21] raw AP / AP_M / HWPERMS / ALL_PERMS bits
    uint64_t status_code;  // [22] CcStatus
};

static CheriWasmResult g_result;

template <typename CC> struct FormatTraits;

template <> struct FormatTraits<CompressedCap128r> {
    static constexpr const char* id = "rv64y";
    static constexpr const char* name = "RV64Y (128-bit)";
    static constexpr bool is_rvy = true;
    static constexpr bool is_v9 = false;
    static constexpr uint64_t level_perms_mask =
        CC128R_PERM_ELEVATE_LEVEL | CC128R_PERM_STORE_LEVEL | CC128R_PERM_LEVEL;
    static uint64_t raw_ap(const CompressedCap128r::cap_t& cap) {
        return (cap.cr_pesbt >> CC128R_FIELD_AP_START) & CC128R_FIELD_AP_MASK_NOT_SHIFTED;
    }
    static uint32_t extra_l8(const CompressedCap128r::cap_t&) { return 0; }
    static uint32_t mode_or_flags(const CompressedCap128r::cap_t& cap) {
        return static_cast<uint32_t>(CompressedCap128r::get_execution_mode(cap));
    }
    static bool noncanon_inf(const CompressedCap128r::cap_t&, const CompressedCap128r::bounds_bits&, uint64_t) {
        return false;
    }
    static uint64_t malformed_meta() {
        // IE=1 (EF=0), encoded E=0 (actual E=MAX_EXPONENT), and B MSB set.
        return 1ULL << CC128R_FIELD_EXP_NONZERO_BOTTOM_LAST;
    }
    static CompressedCap128r::addr_t ebt_from_cap(const CompressedCap128r::cap_t&, uint32_t ebt) { return ebt; }
    static CompressedCap128r::cap_t make_inf(uint8_t lvbits) {
        return CompressedCap128r::make_max_perms_cap(0, 0, CompressedCap128r::MAX_TOP, CompressedCap128r::MODE_CAP,
                                                     lvbits);
    }
    static CompressedCap128r::cap_t decode_ui(uint64_t pesbt, uint64_t addr, bool tag, uint8_t lvbits, bool) {
        return CompressedCap128r::decompress_raw(pesbt, addr, tag, lvbits);
    }
    static constexpr auto mode_cap = CompressedCap128r::MODE_CAP;
    static constexpr auto mode_int = CompressedCap128r::MODE_INT;
};

template <> struct FormatTraits<CompressedCap64r> {
    static constexpr const char* id = "rv32y";
    static constexpr const char* name = "RV32Y (64-bit)";
    static constexpr bool is_rvy = true;
    static constexpr bool is_v9 = false;
    static constexpr uint64_t level_perms_mask =
        CC64R_PERM_ELEVATE_LEVEL | CC64R_PERM_STORE_LEVEL | CC64R_PERM_LEVEL;
    static uint64_t raw_ap(const CompressedCap64r::cap_t& cap) {
        return (cap.cr_pesbt >> CC64R_FIELD_AP_M_START) & CC64R_FIELD_AP_M_MASK_NOT_SHIFTED;
    }
    static uint32_t extra_l8(const CompressedCap64r::cap_t& cap) {
        return static_cast<uint32_t>((cap.cr_pesbt >> CC64R_FIELD_LEN_MSB_START) & CC64R_FIELD_LEN_MSB_MASK_NOT_SHIFTED);
    }
    static uint32_t mode_or_flags(const CompressedCap64r::cap_t& cap) {
        return static_cast<uint32_t>(CompressedCap64r::get_execution_mode(cap));
    }
    static bool noncanon_inf(const CompressedCap64r::cap_t&, const CompressedCap64r::bounds_bits&, uint64_t) {
        return false;
    }
    static uint64_t malformed_meta() {
        // IE=1 (EF=0), encoded E=0 (actual E=MAX_EXPONENT), and B MSB set.
        return 1ULL << CC64R_FIELD_EXP_NONZERO_BOTTOM_LAST;
    }
    static CompressedCap64r::addr_t ebt_from_cap(const CompressedCap64r::cap_t&, uint32_t ebt) { return ebt; }
    static CompressedCap64r::cap_t make_inf(uint8_t lvbits) {
        return CompressedCap64r::make_max_perms_cap(0, 0, CompressedCap64r::MAX_TOP, CompressedCap64r::MODE_CAP, lvbits);
    }
    static CompressedCap64r::cap_t decode_ui(uint64_t pesbt, uint64_t addr, bool tag, uint8_t lvbits, bool) {
        return CompressedCap64r::decompress_raw(static_cast<uint32_t>(pesbt), static_cast<uint32_t>(addr), tag,
                                                lvbits);
    }
    static constexpr auto mode_cap = CompressedCap64r::MODE_CAP;
    static constexpr auto mode_int = CompressedCap64r::MODE_INT;
};

template <> struct FormatTraits<CompressedCap128> {
    static constexpr const char* id = "cc128";
    static constexpr const char* name = "CHERI-128 (v9 / CC128)";
    static constexpr bool is_rvy = false;
    static constexpr bool is_v9 = true;
    static constexpr uint64_t level_perms_mask = 0;
    static uint64_t raw_ap(const CompressedCap128::cap_t& cap) {
        return (cap.cr_pesbt >> CC128_FIELD_HWPERMS_START) & CC128_FIELD_HWPERMS_MASK_NOT_SHIFTED;
    }
    static uint32_t extra_l8(const CompressedCap128::cap_t& cap) {
        return static_cast<uint32_t>(cap.reserved_bits() & 0xffu);
    }
    static uint32_t mode_or_flags(const CompressedCap128::cap_t& cap) {
        return static_cast<uint32_t>(cap.flags());
    }
    static bool noncanon_inf(const CompressedCap128::cap_t&, const CompressedCap128::bounds_bits&, uint64_t) {
        return false;
    }
    static uint64_t malformed_meta() {
        const uint64_t e = CC128_MAX_EXPONENT;
        const uint64_t be = (e & CC128_FIELD_EXPONENT_LOW_PART_MASK_NOT_SHIFTED) << CC128_FIELD_EXPONENT_LOW_PART_START;
        const uint64_t te =
            ((e >> CC128_FIELD_EXPONENT_LOW_PART_SIZE) & CC128_FIELD_EXPONENT_HIGH_PART_MASK_NOT_SHIFTED)
            << CC128_FIELD_EXPONENT_HIGH_PART_START;
        return (1ULL << CC128_FIELD_INTERNAL_EXPONENT_START) | te | be | (1ULL << CC128_FIELD_EXP_NONZERO_BOTTOM_LAST);
    }
    static CompressedCap128::addr_t ebt_from_cap(const CompressedCap128::cap_t&, uint32_t ebt) { return ebt; }
    static CompressedCap128::cap_t make_inf(uint8_t) {
        return CompressedCap128::make_max_perms_cap(0, 0, CompressedCap128::MAX_TOP);
    }
    static CompressedCap128::cap_t decode_ui(uint64_t pesbt, uint64_t addr, bool tag, uint8_t, bool is_mem_xor) {
        return is_mem_xor ? CompressedCap128::decompress_mem(pesbt, addr, tag)
                          : CompressedCap128::decompress_raw(pesbt, addr, tag);
    }
    static constexpr auto mode_cap = CompressedCap128::MODE_CAP;
    static constexpr auto mode_int = CompressedCap128::MODE_INT;
};

template <> struct FormatTraits<CompressedCap128m> {
    static constexpr const char* id = "cc128m";
    static constexpr const char* name = "Morello (CC128m)";
    static constexpr bool is_rvy = false;
    static constexpr bool is_v9 = false;
    static constexpr uint64_t level_perms_mask = 0;
    static uint64_t raw_ap(const CompressedCap128m::cap_t& cap) {
        return (cap.cr_pesbt >> CC128M_FIELD_ALL_PERMS_START) & CC128M_FIELD_ALL_PERMS_MASK_NOT_SHIFTED;
    }
    static uint32_t extra_l8(const CompressedCap128m::cap_t&) { return 0; }
    static uint32_t mode_or_flags(const CompressedCap128m::cap_t& cap) {
        return static_cast<uint32_t>(cap._cr_cursor >> (CompressedCap128m::ADDR_WIDTH - MORELLO_FLAG_BITS));
    }
    static bool noncanon_inf(const CompressedCap128m::cap_t&, const CompressedCap128m::bounds_bits& bb,
                             uint64_t pesbt_mem) {
        if (bb.IE && bb.E == CompressedCap128m::MAX_ENCODABLE_EXPONENT) {
            uint64_t b_hi =
                (pesbt_mem >> CC128M_FIELD_EXP_NONZERO_BOTTOM_START) & CC128M_FIELD_EXP_NONZERO_BOTTOM_MASK_NOT_SHIFTED;
            uint64_t t_hi =
                (pesbt_mem >> CC128M_FIELD_EXP_NONZERO_TOP_START) & CC128M_FIELD_EXP_NONZERO_TOP_MASK_NOT_SHIFTED;
            return b_hi != 0 || t_hi != 0;
        }
        return false;
    }
    static uint64_t malformed_meta() {
        const uint64_t e_enc = ~(static_cast<uint64_t>(CompressedCap128m::MAX_EXPONENT) + 5ULL);
        const uint64_t be =
            (e_enc & CC128M_FIELD_EXPONENT_LOW_PART_MASK_NOT_SHIFTED) << CC128M_FIELD_EXPONENT_LOW_PART_START;
        const uint64_t te =
            ((e_enc >> CC128M_FIELD_EXPONENT_LOW_PART_SIZE) & CC128M_FIELD_EXPONENT_HIGH_PART_MASK_NOT_SHIFTED)
            << CC128M_FIELD_EXPONENT_HIGH_PART_START;
        return (te | be) ^ CompressedCap128m::MEM_XOR_MASK;
    }
    static CompressedCap128m::addr_t ebt_from_cap(const CompressedCap128m::cap_t& cap, uint32_t) {
        return CompressedCap128m::compress_mem(cap) & CompressedCap128m::EBT_MASK;
    }
    static CompressedCap128m::cap_t make_inf(uint8_t) {
        return CompressedCap128m::make_max_perms_cap(0, 0, CompressedCap128m::MAX_TOP);
    }
    static CompressedCap128m::cap_t decode_ui(uint64_t pesbt_mem, uint64_t addr, bool tag, uint8_t, bool) {
        return CompressedCap128m::decompress_mem(pesbt_mem, addr, tag);
    }
};

template <typename CC> static uint64_t ui_pesbt(const typename CC::cap_t& cap) {
    if constexpr (CC::IS_MORELLO) {
        return static_cast<uint64_t>(CC::compress_mem(cap));
    } else {
        return static_cast<uint64_t>(CC::compress_raw(cap));
    }
}

template <typename CC>
static typename CC::addr_t strip_disabled_level_perms(const typename CC::cap_t& cap, typename CC::addr_t perms) {
    if constexpr (FormatTraits<CC>::is_rvy) {
        if (cap.cr_lvbits == 0) {
            perms &= ~static_cast<typename CC::addr_t>(FormatTraits<CC>::level_perms_mask);
        }
    }
    return perms;
}

template <typename CC> static uint64_t clean_arch_perms(const typename CC::cap_t& cap) {
    if constexpr (CC::IS_MORELLO) {
        return static_cast<uint64_t>(cap.all_permissions() & CC::PERMS_MASK);
    } else {
        const auto p = static_cast<typename CC::addr_t>(cap.all_permissions() & CC::PERMS_ALL);
        return static_cast<uint64_t>(strip_disabled_level_perms<CC>(cap, p));
    }
}

template <typename CC>
static uint64_t fill_result(const typename CC::cap_t& cap, bool exact, uint32_t status = CC_STATUS_OK,
                            uint64_t ebt_out = 0) {
    using Traits = FormatTraits<CC>;
    using len_t = typename CC::length_t;
    const auto bb = CC::extract_bounds_bits(cap.cr_pesbt);
    const auto rep = CC::compute_representable_range(cap);
    const len_t top = cap._cr_top;
    const len_t len = (top >= cap.cr_base) ? (top - cap.cr_base) : 0;
    const uint64_t pesbt_raw = static_cast<uint64_t>(CC::compress_raw(cap));
    const uint64_t pesbt_mem = static_cast<uint64_t>(CC::compress_mem(cap));
    const uint64_t baddr = static_cast<uint64_t>(CC::cap_bounds_address(cap._cr_cursor));
    const uint64_t raw_ap = Traits::raw_ap(cap);

    bool has_res = cap.reserved_bits() != 0;
    if constexpr (Traits::is_rvy && CC::ADDR_WIDTH == 64) {
        if (cap.cr_lvbits == 0) {
            const auto inf0 = Traits::make_inf(0);
            const uint64_t lv0_ap_mask = Traits::raw_ap(inf0);
            if ((raw_ap & ~lv0_ap_mask) != 0) {
                has_res = true;
            }
        }
    }

    const uint64_t len_hi = (sizeof(len_t) > 8) ? static_cast<uint64_t>(static_cast<unsigned __int128>(len) >> 64) : 0;
    const uint64_t top_hi = (sizeof(len_t) > 8) ? static_cast<uint64_t>(static_cast<unsigned __int128>(top) >> 64) : 0;
    const uint64_t rmax_hi =
        (sizeof(len_t) > 8) ? static_cast<uint64_t>(static_cast<unsigned __int128>(rep.rep_max) >> 64) : 0;
    const uint64_t rspan_hi =
        (sizeof(len_t) > 8) ? static_cast<uint64_t>(static_cast<unsigned __int128>(rep.rep_span) >> 64) : 0;

    g_result.base = static_cast<uint64_t>(cap.cr_base);
    g_result.top_lo = static_cast<uint64_t>(top);
    g_result.top_hi = top_hi;
    g_result.length_lo = static_cast<uint64_t>(len);
    g_result.length_hi = len_hi;
    g_result.addr = static_cast<uint64_t>(cap._cr_cursor);
    g_result.pesbt_raw = pesbt_raw;
    g_result.pesbt_mem = pesbt_mem;
    g_result.rep_min = static_cast<uint64_t>(rep.rep_min);
    g_result.rep_max_lo = static_cast<uint64_t>(rep.rep_max);
    g_result.rep_max_hi = rmax_hi;
    g_result.rep_span_lo = static_cast<uint64_t>(rep.rep_span);
    g_result.rep_span_hi = rspan_hi;
    g_result.cram = (len <= CC::MAX_ADDR) ? static_cast<uint64_t>(CC::representable_mask(static_cast<typename CC::addr_t>(len)))
                                          : static_cast<uint64_t>(CC::MAX_ADDR);
    g_result.crrl = (len <= CC::MAX_ADDR)
                        ? static_cast<uint64_t>(CC::representable_length(static_cast<typename CC::addr_t>(len)))
                        : ((CC::ADDR_WIDTH == 32) ? (1ULL << 32) : 0ULL);

    const bool noncanon = Traits::noncanon_inf(cap, bb, pesbt_mem);
    const bool perms_valid = cap.has_valid_permissions_encoding();
    g_result.meta_fields = (static_cast<uint64_t>(bb.E)) |
                           (static_cast<uint64_t>(bb.IE ? 1 : 0) << 8) |
                           (static_cast<uint64_t>(cap.cr_bounds_valid ? 1 : 0) << 9) |
                           (static_cast<uint64_t>(cap.cr_tag ? 1 : 0) << 10) |
                           (static_cast<uint64_t>(cap.is_sealed() ? 1 : 0) << 11) |
                           (static_cast<uint64_t>(exact ? 1 : 0) << 12) |
                           (static_cast<uint64_t>(noncanon ? 1 : 0) << 13) |
                           (static_cast<uint64_t>(cap.level() ? 1 : 0) << 14) |
                           (static_cast<uint64_t>(has_res ? 1 : 0) << 15) |
                           (static_cast<uint64_t>(perms_valid ? 1 : 0) << 16) |
                           (static_cast<uint64_t>(rep.align_bits & 0x7fu) << 17) |
                           (static_cast<uint64_t>(rep.L_carry ? 1 : 0) << 24) |
                           (static_cast<uint64_t>(rep.L_msb ? 1 : 0) << 25);

    g_result.bt_fields = (static_cast<uint64_t>(bb.B & 0xffffu)) |
                         (static_cast<uint64_t>(bb.T & 0xffffu) << 16) |
                         (static_cast<uint64_t>(rep.A & 0xffffu) << 32) |
                         (static_cast<uint64_t>(rep.R & 0xffffu) << 48);

    g_result.corr_fields = (static_cast<uint64_t>(static_cast<uint8_t>(rep.c_b))) |
                           (static_cast<uint64_t>(static_cast<uint8_t>(rep.c_t)) << 8) |
                           (static_cast<uint64_t>(Traits::mode_or_flags(cap) & 0xffu) << 16) |
                           (static_cast<uint64_t>(Traits::extra_l8(cap) & 0xffu) << 24) |
                           (static_cast<uint64_t>(cap.type()) << 32);

    g_result.perms_fields = (clean_arch_perms<CC>(cap) & 0xffffffffULL) |
                            (static_cast<uint64_t>(cap.software_permissions()) << 32);
    g_result.bounds_addr = baddr;
    g_result.ebt_out = ebt_out;
    g_result.raw_ap_field = raw_ap;
    g_result.status_code = status;
    return ui_pesbt<CC>(cap);
}

template <typename CC> static typename CC::length_t make_len(uint64_t lo, uint32_t hi) {
    if constexpr (sizeof(typename CC::length_t) > 8) {
        return (static_cast<typename CC::length_t>(hi) << 64) | static_cast<typename CC::length_t>(lo);
    } else {
        uint64_t v = (hi != 0 || lo > CC::MAX_TOP) ? static_cast<uint64_t>(CC::MAX_TOP) : lo;
        return static_cast<typename CC::length_t>(v);
    }
}

template <typename CC>
static void do_decode(uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits, uint32_t is_mem_xor) {
    auto cap = FormatTraits<CC>::decode_ui(pesbt, addr, tag != 0, lvbits ? 1 : 0, is_mem_xor != 0);
    fill_result<CC>(cap, true, CC_STATUS_OK);
}

template <typename CC>
static void do_compute_bounds(uint64_t req_base, uint64_t len_lo, uint32_t len_hi, uint32_t lvbits) {
    using addr_t = typename CC::addr_t;
    using len_t = typename CC::length_t;
    const addr_t raw_base = static_cast<addr_t>(req_base & CC::MAX_ADDR);
    const addr_t baddr = CC::cap_bounds_address(raw_base);
    len_t req_len = make_len<CC>(len_lo, len_hi);
    if (req_len > CC::MAX_TOP) {
        req_len = CC::MAX_TOP;
    }
    len_t req_top = (req_len > CC::MAX_TOP - baddr) ? CC::MAX_TOP : (static_cast<len_t>(baddr) + req_len);
    addr_t align_mask = 0;
    bool exact = false;
    const uint32_t ebt = CC::compute_ebt(baddr, req_top, &align_mask, &exact);
    auto cap = CC::decompress_raw(static_cast<addr_t>(ebt), raw_base, true, lvbits ? 1 : 0);
    const uint64_t ebt_out = static_cast<uint64_t>(FormatTraits<CC>::ebt_from_cap(cap, ebt));
    fill_result<CC>(cap, exact, CC_STATUS_OK, ebt_out);
    g_result.cram = (req_len <= CC::MAX_ADDR)
                        ? static_cast<uint64_t>(CC::representable_mask(static_cast<addr_t>(req_len)))
                        : static_cast<uint64_t>(CC::MAX_ADDR);
    g_result.crrl = (req_len <= CC::MAX_ADDR)
                        ? static_cast<uint64_t>(CC::representable_length(static_cast<addr_t>(req_len)))
                        : ((CC::ADDR_WIDTH == 32) ? (1ULL << 32) : 0ULL);
}

template <typename CC>
static uint32_t do_is_representable(uint64_t pesbt, uint64_t cur_addr, uint64_t new_addr, uint32_t lvbits,
                                    uint32_t precise) {
    auto cap = FormatTraits<CC>::decode_ui(pesbt, cur_addr, true, lvbits ? 1 : 0, false);
    return CC::is_representable_with_addr(cap, static_cast<typename CC::addr_t>(new_addr), precise != 0) ? 1u : 0u;
}

template <typename CC>
static uint64_t do_legalize_perms(uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits, uint64_t req_perms) {
    auto cap = FormatTraits<CC>::decode_ui(pesbt, addr, tag != 0, lvbits ? 1 : 0, false);
    auto masked = static_cast<typename CC::addr_t>(req_perms) & CC::PERMS_MASK;
    masked = strip_disabled_level_perms<CC>(cap, masked);
    auto legal = CC::legalize_permissions(cap, masked);
    return static_cast<uint64_t>(legal);
}

template <typename CC>
static uint64_t do_set_perms(uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits, uint64_t req_perms,
                             uint32_t preserve_sw) {
    auto cap = FormatTraits<CC>::decode_ui(pesbt, addr, tag != 0, lvbits ? 1 : 0, false);
    typename CC::addr_t next = static_cast<typename CC::addr_t>(req_perms);
    if (preserve_sw) {
        const auto sw = static_cast<typename CC::addr_t>(cap.software_permissions()) << CC::UPERMS_SHFT;
        next = (next & CC::PERMS_ALL) | sw;
    } else {
        next &= CC::PERMS_MASK;
    }
    next = strip_disabled_level_perms<CC>(cap, next);
    const auto legal = CC::legalize_permissions(cap, next);
    CC::set_permissions(&cap, legal);
    return fill_result<CC>(cap, true, CC_STATUS_OK);
}

template <typename CC>
static uint64_t do_and_perms(uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits, uint64_t perm_mask) {
    auto cap = FormatTraits<CC>::decode_ui(pesbt, addr, tag != 0, lvbits ? 1 : 0, false);
    uint32_t status = CC_STATUS_OK;
    if (cap.is_sealed()) {
        cap.cr_tag = 0;
        status = CC_STATUS_SEALED;
    }
    typename CC::addr_t next;
    if constexpr (CC::IS_MORELLO) {
        next = static_cast<typename CC::addr_t>(clean_arch_perms<CC>(cap) & perm_mask);
    } else {
        const auto cur_arch = static_cast<typename CC::addr_t>(clean_arch_perms<CC>(cap));
        const auto sw = static_cast<typename CC::addr_t>(cap.software_permissions()) << CC::UPERMS_SHFT;
        next = (cur_arch & static_cast<typename CC::addr_t>(perm_mask)) | sw;
    }
    next = strip_disabled_level_perms<CC>(cap, next);
    const auto legal = CC::legalize_permissions(cap, next);
    CC::set_permissions(&cap, legal);
    return fill_result<CC>(cap, true, status);
}

template <typename CC>
static uint64_t do_set_sw_perms(uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits, uint32_t sw_perms) {
    auto cap = FormatTraits<CC>::decode_ui(pesbt, addr, tag != 0, lvbits ? 1 : 0, false);
    const auto sw = static_cast<typename CC::addr_t>(sw_perms & CC::UPERMS_ALL) << CC::UPERMS_SHFT;
    const auto next = (static_cast<typename CC::addr_t>(cap.all_permissions()) & CC::PERMS_ALL) | sw;
    CC::set_permissions(&cap, strip_disabled_level_perms<CC>(cap, next));
    return fill_result<CC>(cap, true, CC_STATUS_OK);
}

template <typename CC>
static uint64_t do_set_level(uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits, uint32_t level) {
    auto cap = FormatTraits<CC>::decode_ui(pesbt, addr, tag != 0, lvbits ? 1 : 0, false);
    if constexpr (FormatTraits<CC>::is_rvy) {
        if (cap.cr_lvbits > 0) {
            CC::update_level(&cap, level ? 1 : 0);
        }
    } else if (!cap.is_sealed()) {
        CC::update_level(&cap, level ? 1 : 0);
    }
    return fill_result<CC>(cap, true, CC_STATUS_OK);
}

template <typename CC>
static uint64_t do_set_addr(uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits, uint64_t new_addr) {
    using addr_t = typename CC::addr_t;
    auto cap = FormatTraits<CC>::decode_ui(pesbt, addr, tag != 0, lvbits ? 1 : 0, false);
    const addr_t target = static_cast<addr_t>(new_addr & CC::MAX_ADDR);
    uint32_t status = CC_STATUS_OK;
    if (cap.is_sealed()) {
        cap.cr_tag = 0;
        status = CC_STATUS_SEALED;
    } else if (!cap.cr_bounds_valid) {
        cap.cr_tag = 0;
        status = CC_STATUS_MALFORMED;
    } else if (CC::cap_sign_change_causes_unrepresentability(cap, cap._cr_cursor, target)) {
        cap.cr_tag = 0;
        status = CC_STATUS_MORELLO_SIGN_CHANGE;
    } else if (!CC::is_representable_with_addr(cap, target, true)) {
        cap.cr_tag = 0;
        status = CC_STATUS_UNREPRESENTABLE;
    }
    auto next = CC::decompress_raw(cap.cr_pesbt, target, cap.cr_tag != 0, lvbits ? 1 : 0);
    return fill_result<CC>(next, true, status);
}

template <typename CC>
static uint64_t do_set_bounds(uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits, uint64_t len_lo,
                              uint32_t len_hi, uint32_t exact_only) {
    using len_t = typename CC::length_t;
    auto cap = FormatTraits<CC>::decode_ui(pesbt, addr, tag != 0, lvbits ? 1 : 0, false);
    const bool was_tagged = cap.cr_tag != 0;
    const bool was_sealed = cap.is_sealed();
    const bool was_valid = cap.cr_bounds_valid != 0;
    const auto old_base = cap.cr_base;
    const auto old_top = cap._cr_top;
    const auto baddr = CC::cap_bounds_address(cap._cr_cursor);
    len_t req_len = make_len<CC>(len_lo, len_hi);
    if (req_len > CC::MAX_TOP) {
        req_len = CC::MAX_TOP;
    }
    const bool mono_fail = (req_len > old_top) || (baddr > old_top - req_len) || (baddr < old_base);
    const bool exact = CC::setbounds(&cap, req_len);
    uint32_t status = CC_STATUS_OK;
    if (was_sealed) {
        status = CC_STATUS_SEALED;
    } else if (!was_valid) {
        status = CC_STATUS_MALFORMED;
    } else if (mono_fail) {
        status = CC_STATUS_MONOTONICITY;
    } else if constexpr (CC::IS_MORELLO) {
        if (was_tagged && !cap.cr_tag) {
            status = CC_STATUS_MORELLO_TBI_BOUND;
        }
    }
    if (status == CC_STATUS_OK && exact_only && !exact) {
        cap.cr_tag = 0;
        status = CC_STATUS_INEXACT;
    }
    return fill_result<CC>(cap, exact, status);
}

template <typename CC>
static uint64_t do_set_mode(uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits, uint32_t mode) {
    auto cap = FormatTraits<CC>::decode_ui(pesbt, addr, tag != 0, lvbits ? 1 : 0, false);
    uint32_t status = CC_STATUS_OK;
    if (cap.is_sealed()) {
        cap.cr_tag = 0;
        status = CC_STATUS_SEALED;
    }
    if constexpr (CC::IS_MORELLO) {
        auto perms = static_cast<typename CC::addr_t>(cap.all_permissions());
        if (mode) {
            perms |= CC128M_PERM_EXECUTIVE;
        } else {
            perms &= ~static_cast<typename CC::addr_t>(CC128M_PERM_EXECUTIVE);
        }
        CC::set_permissions(&cap, perms);
    } else {
        auto target = mode ? FormatTraits<CC>::mode_int : FormatTraits<CC>::mode_cap;
        if (!CC::set_execution_mode(&cap, target) && status == CC_STATUS_OK) {
            status = CC_STATUS_NO_EXEC;
        }
    }
    return fill_result<CC>(cap, true, status);
}

template <typename CC>
static uint64_t do_set_otype(uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits, uint32_t otype,
                             uint32_t check_sealed) {
    auto cap = FormatTraits<CC>::decode_ui(pesbt, addr, tag != 0, lvbits ? 1 : 0, false);
    uint32_t status = CC_STATUS_OK;
    if (check_sealed && cap.is_sealed()) {
        cap.cr_tag = 0;
        status = CC_STATUS_ALREADY_SEALED;
    } else {
        CC::update_otype(&cap, otype & CC::MAX_REPRESENTABLE_OTYPE);
    }
    return fill_result<CC>(cap, true, status);
}

template <typename CC>
static uint64_t do_toggle_perm(uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits, uint64_t perm_bit,
                               uint32_t enable) {
    using Traits = FormatTraits<CC>;
    using addr_t = typename CC::addr_t;
    const uint8_t lv = lvbits ? 1 : 0;
    auto cap = Traits::decode_ui(pesbt, addr, tag != 0, lv, false);
    const addr_t bit = static_cast<addr_t>(perm_bit);

    if constexpr (CC::IS_MORELLO) {
        const addr_t cur = static_cast<addr_t>(clean_arch_perms<CC>(cap));
        const addr_t next = (enable ? (cur | bit) : (cur & ~bit)) & CC::PERMS_MASK;
        CC::set_permissions(&cap, next);
        return fill_result<CC>(cap, true, CC_STATUS_OK);
    } else if constexpr (!Traits::is_rvy) {
        const addr_t cur = static_cast<addr_t>(clean_arch_perms<CC>(cap));
        const addr_t sw = static_cast<addr_t>(cap.software_permissions()) << CC::UPERMS_SHFT;
        const addr_t next = ((enable ? (cur | bit) : (cur & ~bit)) & CC::PERMS_ALL) | sw;
        CC::set_permissions(&cap, next);
        return fill_result<CC>(cap, true, CC_STATUS_OK);
    } else {
        const addr_t lv_flag = (lv && cap.level()) ? static_cast<addr_t>(CC128R_PERM_LEVEL) : 0;
        const addr_t sw = static_cast<addr_t>(cap.software_permissions()) << CC::UPERMS_SHFT;
        const addr_t allowed = strip_disabled_level_perms<CC>(cap, CC::PERMS_ALL & ~static_cast<addr_t>(CC128R_PERM_LEVEL));
        const addr_t cur_arch = static_cast<addr_t>(clean_arch_perms<CC>(cap)) & allowed;

        if (!enable) {
            const addr_t next = strip_disabled_level_perms<CC>(cap, (cur_arch & ~bit) | lv_flag | sw);
            CC::set_permissions(&cap, CC::legalize_permissions(cap, next));
            return fill_result<CC>(cap, true, CC_STATUS_OK);
        }

        const addr_t target = (cur_arch | bit) & allowed;
        const addr_t direct = target | lv_flag;
        if (CC::legalize_permissions(cap, direct) == direct) {
            CC::set_permissions(&cap, direct | sw);
            return fill_result<CC>(cap, true, CC_STATUS_OK);
        }

        // Order R before W so minimal-addition ties prefer Read over Write.
        const addr_t bits_lv[8] = {
            CC128R_PERM_READ,
            CC128R_PERM_WRITE,
            CC128R_PERM_CAPABILITY,
            CC128R_PERM_EXECUTE,
            CC128R_PERM_LOAD_MUTABLE,
            CC128R_PERM_ACCESS_SYS_REGS,
            CC128R_PERM_ELEVATE_LEVEL,
            CC128R_PERM_STORE_LEVEL,
        };
        const unsigned count = lv ? 8u : 6u;
        const unsigned total = 1u << count;

        addr_t best_superset = 0;
        bool have_superset = false;
        int best_superset_cost = 99;
        addr_t best_any = 0;
        bool have_any = false;
        int best_any_cost = 99;

        for (unsigned m = 0; m < total; m++) {
            addr_t cand = 0;
            for (unsigned i = 0; i < count; i++) {
                if (m & (1u << i)) cand |= bits_lv[i];
            }
            if ((cand & bit) == 0) continue;
            const addr_t test = cand | lv_flag;
            if (CC::legalize_permissions(cap, test) != test) continue;
            const int dist = __builtin_popcount(static_cast<unsigned>(cand ^ target));
            if ((cand & target) == target) {
                if (!have_superset || dist < best_superset_cost) {
                    have_superset = true;
                    best_superset = cand;
                    best_superset_cost = dist;
                }
            } else if (!have_any || dist < best_any_cost) {
                have_any = true;
                best_any = cand;
                best_any_cost = dist;
            }
        }

        const addr_t chosen = have_superset ? best_superset : (have_any ? best_any : cur_arch);
        CC::set_permissions(&cap, chosen | lv_flag | sw);
        return fill_result<CC>(cap, true, CC_STATUS_OK);
    }
}

/* ============================================================================
 * Embedded JSON Metadata Builder
 * ============================================================================ */

static char g_metadata[16384];
static uint32_t g_metadata_len = 0;

struct JsonWriter {
    char* buf;
    uint32_t cap;
    uint32_t pos = 0;

    __attribute__((noinline)) void ch(char c) {
        if (pos + 1 < cap) {
            buf[pos++] = c;
        }
    }
    __attribute__((noinline)) void str(const char* s) {
        while (*s && pos + 1 < cap) {
            buf[pos++] = *s++;
        }
    }
    __attribute__((noinline)) void qstr(const char* s) {
        ch('"');
        str(s);
        ch('"');
    }
    __attribute__((noinline)) void u64(uint64_t v) {
        char tmp[24];
        int n = 0;
        if (v == 0) {
            ch('0');
            return;
        }
        while (v > 0) {
            tmp[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
        while (n > 0) {
            ch(tmp[--n]);
        }
    }
    __attribute__((noinline)) void i64(int64_t v) {
        if (v < 0) {
            ch('-');
            u64(static_cast<uint64_t>(-v));
        } else {
            u64(static_cast<uint64_t>(v));
        }
    }
    __attribute__((noinline)) void hexstr(uint64_t v) {
        static constexpr char kHex[] = "0123456789abcdef";
        char tmp[18];
        int n = 0;
        str("\"0x");
        if (v == 0) {
            ch('0');
        } else {
            while (v > 0) {
                tmp[n++] = kHex[v & 0xfu];
                v >>= 4;
            }
            while (n > 0) {
                ch(tmp[--n]);
            }
        }
        ch('"');
    }
    __attribute__((noinline)) void boolean(bool b) { str(b ? "true" : "false"); }
};

static uint32_t bit_index(uint64_t mask) {
    uint32_t idx = 0;
    while (mask > 1u) {
        mask >>= 1;
        idx++;
    }
    return idx;
}

template <typename CC> static void write_format_common(JsonWriter& j) {
    using Traits = FormatTraits<CC>;
    auto inf0 = Traits::make_inf(0);
    auto inf1 = Traits::make_inf(1);
    j.qstr(Traits::id);
    j.str(":{");
    j.str("\"id\":"); j.qstr(Traits::id);
    j.str(",\"name\":"); j.qstr(Traits::name);
    j.str(",\"capBits\":"); j.u64(CC::CAP_BITS);
    j.str(",\"xlen\":"); j.u64(CC::ADDR_WIDTH);
    j.str(",\"hexDigits\":"); j.u64(CC::ADDR_WIDTH / 4);
    j.str(",\"mw\":"); j.u64(CC::MANTISSA_WIDTH);
    j.str(",\"ew\":"); j.u64(CC::EXPONENT_WIDTH);
    j.str(",\"maxE\":"); j.u64(CC::MAX_EXPONENT);
    j.str(",\"maxEncodableE\":"); j.u64(CC::MAX_ENCODABLE_EXPONENT);
    j.str(",\"memXorMask\":"); j.hexstr(static_cast<uint64_t>(CC::MEM_XOR_MASK));
    j.str(",\"cursorMask\":"); j.hexstr(static_cast<uint64_t>(CC::CURSOR_MASK));
    j.str(",\"flagBits\":"); j.u64(CC::IS_MORELLO ? MORELLO_FLAG_BITS : 0);
    j.str(",\"ebtMask\":"); j.hexstr(static_cast<uint64_t>(CC::EBT_MASK));
    j.str(",\"nullMeta\":"); j.hexstr(static_cast<uint64_t>(CC::NULL_PESBT));
    j.str(",\"malformedMeta\":"); j.hexstr(Traits::malformed_meta());
    j.str(",\"infiniteMeta\":{\"0\":"); j.hexstr(ui_pesbt<CC>(inf0));
    j.str(",\"1\":"); j.hexstr(ui_pesbt<CC>(inf1)); j.ch('}');
    j.str(",\"permsAll\":"); j.u64(static_cast<uint64_t>(CC::PERMS_ALL));
    j.str(",\"upermsAll\":"); j.u64(static_cast<uint64_t>(CC::UPERMS_ALL));
    j.str(",\"upermsShft\":"); j.u64(CC::UPERMS_SHFT);
    j.str(",\"permsMask\":"); j.u64(static_cast<uint64_t>(CC::PERMS_MASK));
}

#define EMIT_FIELD_ITEM(Name, PREFIX, J, FIRST)                                                                        \
    if (!FIRST) J.ch(',');                                                                                             \
    FIRST = false;                                                                                                     \
    J.qstr(#Name);                                                                                                     \
    J.str(":{\"hi\":");                                                                                                \
    J.i64(PREFIX##_FIELD_##Name##_LAST);                                                                               \
    J.str(",\"lo\":");                                                                                                 \
    J.i64(PREFIX##_FIELD_##Name##_START);                                                                              \
    J.ch('}');

#define EMIT_PERM_ITEM(Name, PREFIX, J, FIRST)                                                                         \
    if (!FIRST) J.ch(',');                                                                                             \
    FIRST = false;                                                                                                     \
    J.str("{\"name\":");                                                                                               \
    J.qstr(#Name);                                                                                                     \
    J.str(",\"bit\":");                                                                                                \
    J.u64(bit_index(static_cast<uint64_t>(PREFIX##_##Name)));                                                          \
    J.str(",\"mask\":");                                                                                               \
    J.u64(static_cast<uint64_t>(PREFIX##_##Name));                                                                     \
    J.ch('}');

#define EMIT_OTYPE_ITEM(Name, PREFIX, J, FIRST)                                                                        \
    if (!FIRST) J.ch(',');                                                                                             \
    FIRST = false;                                                                                                     \
    J.qstr(#Name);                                                                                                     \
    J.ch(':');                                                                                                         \
    J.u64(static_cast<uint64_t>(PREFIX##_##Name));

#define WASM_RVY_PERMS(ITEM, ...)                                                                                      \
    ITEM(PERM_WRITE, __VA_ARGS__)                                                                                      \
    ITEM(PERM_LOAD_MUTABLE, __VA_ARGS__)                                                                               \
    ITEM(PERM_ELEVATE_LEVEL, __VA_ARGS__)                                                                              \
    ITEM(PERM_STORE_LEVEL, __VA_ARGS__)                                                                                \
    ITEM(PERM_LEVEL, __VA_ARGS__)                                                                                      \
    ITEM(PERM_CAPABILITY, __VA_ARGS__)                                                                                 \
    ITEM(PERM_ACCESS_SYS_REGS, __VA_ARGS__)                                                                            \
    ITEM(PERM_EXECUTE, __VA_ARGS__)                                                                                    \
    ITEM(PERM_READ, __VA_ARGS__)

#define WASM_CC128R_PERMS WASM_RVY_PERMS
#define WASM_CC64R_PERMS WASM_RVY_PERMS

#define WASM_CC128_PERMS(ITEM, ...)                                                                                    \
    ITEM(PERM_GLOBAL, __VA_ARGS__)                                                                                     \
    ITEM(PERM_EXECUTE, __VA_ARGS__)                                                                                    \
    ITEM(PERM_LOAD, __VA_ARGS__)                                                                                       \
    ITEM(PERM_STORE, __VA_ARGS__)                                                                                      \
    ITEM(PERM_LOAD_CAP, __VA_ARGS__)                                                                                   \
    ITEM(PERM_STORE_CAP, __VA_ARGS__)                                                                                  \
    ITEM(PERM_STORE_LOCAL, __VA_ARGS__)                                                                                \
    ITEM(PERM_SEAL, __VA_ARGS__)                                                                                       \
    ITEM(PERM_CINVOKE, __VA_ARGS__)                                                                                    \
    ITEM(PERM_UNSEAL, __VA_ARGS__)                                                                                     \
    ITEM(PERM_ACCESS_SYS_REGS, __VA_ARGS__)                                                                            \
    ITEM(PERM_SETCID, __VA_ARGS__)

#define WASM_CC128M_PERMS(ITEM, ...)                                                                                   \
    ITEM(PERM_GLOBAL, __VA_ARGS__)                                                                                     \
    ITEM(PERM_EXECUTIVE, __VA_ARGS__)                                                                                  \
    ITEM(PERM_MUTABLE_LOAD, __VA_ARGS__)                                                                               \
    ITEM(PERM_SETCID, __VA_ARGS__)                                                                                     \
    ITEM(PERM_BRANCH_SEALED_PAIR, __VA_ARGS__)                                                                         \
    ITEM(PERM_SYSTEM, __VA_ARGS__)                                                                                     \
    ITEM(PERM_UNSEAL, __VA_ARGS__)                                                                                     \
    ITEM(PERM_SEAL, __VA_ARGS__)                                                                                       \
    ITEM(PERM_STORE_LOCAL, __VA_ARGS__)                                                                                \
    ITEM(PERM_STORE_CAP, __VA_ARGS__)                                                                                  \
    ITEM(PERM_LOAD_CAP, __VA_ARGS__)                                                                                   \
    ITEM(PERM_EXECUTE, __VA_ARGS__)                                                                                    \
    ITEM(PERM_STORE, __VA_ARGS__)                                                                                      \
    ITEM(PERM_LOAD, __VA_ARGS__)

#define WASM_CC128R_FIELDS(ITEM, ...)                                                                                  \
    ITEM(SDP, __VA_ARGS__) ITEM(RESERVED1, __VA_ARGS__) ITEM(AP_M, __VA_ARGS__) ITEM(AP, __VA_ARGS__)                  \
    ITEM(MODE, __VA_ARGS__) ITEM(LEVEL, __VA_ARGS__) ITEM(RESERVED0, __VA_ARGS__) ITEM(OTYPE, __VA_ARGS__)             \
    ITEM(EBT, __VA_ARGS__) ITEM(EXPONENT_FORMAT, __VA_ARGS__) ITEM(EXP_ZERO_TOP, __VA_ARGS__)                          \
    ITEM(EXP_ZERO_BOTTOM, __VA_ARGS__) ITEM(EXP_NONZERO_TOP, __VA_ARGS__) ITEM(EXPONENT_HIGH_PART, __VA_ARGS__)       \
    ITEM(EXP_NONZERO_BOTTOM, __VA_ARGS__) ITEM(EXPONENT_LOW_PART, __VA_ARGS__)

#define WASM_CC64R_FIELDS(ITEM, ...)                                                                                   \
    ITEM(SDP, __VA_ARGS__) ITEM(AP_M, __VA_ARGS__) ITEM(MODE, __VA_ARGS__) ITEM(LEVEL, __VA_ARGS__)                    \
    ITEM(RESERVED1, __VA_ARGS__) ITEM(RESERVED0, __VA_ARGS__) ITEM(OTYPE, __VA_ARGS__) ITEM(EBT, __VA_ARGS__)          \
    ITEM(EXPONENT_FORMAT, __VA_ARGS__) ITEM(LEN_MSB, __VA_ARGS__) ITEM(EXP_ZERO_TOP, __VA_ARGS__)                      \
    ITEM(EXP_ZERO_BOTTOM, __VA_ARGS__) ITEM(EXP_NONZERO_TOP, __VA_ARGS__) ITEM(EXPONENT_HIGH_PART, __VA_ARGS__)       \
    ITEM(EXP_NONZERO_BOTTOM, __VA_ARGS__) ITEM(EXPONENT_LOW_PART, __VA_ARGS__)

#define WASM_CC128_FIELDS(ITEM, ...)                                                                                   \
    ITEM(UPERMS, __VA_ARGS__) ITEM(HWPERMS, __VA_ARGS__) ITEM(RESERVED, __VA_ARGS__) ITEM(FLAGS, __VA_ARGS__)          \
    ITEM(OTYPE, __VA_ARGS__) ITEM(EBT, __VA_ARGS__) ITEM(INTERNAL_EXPONENT, __VA_ARGS__)                               \
    ITEM(EXP_ZERO_TOP, __VA_ARGS__) ITEM(EXP_ZERO_BOTTOM, __VA_ARGS__) ITEM(EXP_NONZERO_TOP, __VA_ARGS__)              \
    ITEM(EXPONENT_HIGH_PART, __VA_ARGS__) ITEM(EXP_NONZERO_BOTTOM, __VA_ARGS__) ITEM(EXPONENT_LOW_PART, __VA_ARGS__)

#define WASM_CC128M_FIELDS(ITEM, ...)                                                                                  \
    ITEM(ALL_PERMS, __VA_ARGS__) ITEM(UPERMS, __VA_ARGS__) ITEM(OTYPE, __VA_ARGS__) ITEM(EBT, __VA_ARGS__)             \
    ITEM(EXPONENT_ZERO, __VA_ARGS__) ITEM(EXP_ZERO_TOP, __VA_ARGS__) ITEM(EXP_ZERO_BOTTOM, __VA_ARGS__)                \
    ITEM(EXP_NONZERO_TOP, __VA_ARGS__) ITEM(EXPONENT_HIGH_PART, __VA_ARGS__) ITEM(EXP_NONZERO_BOTTOM, __VA_ARGS__)     \
    ITEM(EXPONENT_LOW_PART, __VA_ARGS__)

#define OR_PERM_ITEM(Name, PREFIX) static_cast<uint64_t>(PREFIX##_##Name) |
#define CHECK_PERMS_MATCH(CC, PREFIX)                                                                                  \
    static_assert((WASM_##PREFIX##_PERMS(OR_PERM_ITEM, PREFIX) 0ULL) == static_cast<uint64_t>(CC::PERMS_ALL),          \
                  "WASM_" #PREFIX "_PERMS must match " #CC "::PERMS_ALL")

CHECK_PERMS_MATCH(CompressedCap128r, CC128R);
CHECK_PERMS_MATCH(CompressedCap64r, CC64R);
CHECK_PERMS_MATCH(CompressedCap128, CC128);
CHECK_PERMS_MATCH(CompressedCap128m, CC128M);

#define EMIT_FORMAT_JSON(CC, PREFIX)                                                                                   \
    do {                                                                                                               \
        write_format_common<CC>(j);                                                                                    \
        j.str(",\"fields\":{");                                                                                        \
        bool first_f = true;                                                                                           \
        WASM_##PREFIX##_FIELDS(EMIT_FIELD_ITEM, PREFIX, j, first_f)                                                    \
        j.ch('}');                                                                                                     \
        j.str(",\"perms\":[");                                                                                         \
        bool first_p = true;                                                                                           \
        WASM_##PREFIX##_PERMS(EMIT_PERM_ITEM, PREFIX, j, first_p)                                                      \
        j.ch(']');                                                                                                     \
        j.str(",\"otypes\":{");                                                                                        \
        bool first_o = true;                                                                                           \
        PREFIX##_LS_SPECIAL_OTYPES(EMIT_OTYPE_ITEM, PREFIX, j, first_o)                                                \
        j.str(",\"MIN_RESERVED\":"); j.u64(CC::MIN_RESERVED_OTYPE);                                                    \
        j.str(",\"MAX_REPRESENTABLE\":"); j.u64(CC::MAX_REPRESENTABLE_OTYPE);                                          \
        j.str("}}");                                                                                                   \
    } while (false)

static void write_rv32y_ap_table(JsonWriter& j, uint8_t lvbits) {
    j.qstr(lvbits ? "1" : "0");
    j.str(":[");
    for (uint32_t apm = 0; apm < 32; apm++) {
        if (apm > 0) j.ch(',');
        const uint32_t pesbt = apm << CC64R_FIELD_AP_M_START;
        const auto cap = CompressedCap64r::decompress_raw(pesbt, 0, false, lvbits);
        const bool valid = cap.has_valid_permissions_encoding();
        const uint32_t perms = static_cast<uint32_t>(clean_arch_perms<CompressedCap64r>(cap));
        const uint32_t q = (apm >> 3) & 3u;
        const uint32_t f = apm & 7u;
        const bool has_exec = valid && ((perms & CC64R_PERM_EXECUTE) != 0);
        j.str("{\"raw\":"); j.u64(apm);
        j.str(",\"quadrant\":"); j.u64(q);
        j.str(",\"field\":"); j.u64(f);
        j.str(",\"valid\":"); j.boolean(valid);
        j.str(",\"perms\":"); j.u64(perms);
        j.str(",\"mode\":");
        if (has_exec) {
            j.u64(static_cast<uint32_t>(CompressedCap64r::get_execution_mode(cap)));
        } else {
            j.str("null");
        }
        j.ch('}');
    }
    j.ch(']');
}

static void build_metadata_once() {
    if (g_metadata_len != 0) return;
    JsonWriter j{g_metadata, sizeof(g_metadata), 0};
    j.str("{\"formats\":{");
    EMIT_FORMAT_JSON(CompressedCap128r, CC128R);
    j.ch(',');
    EMIT_FORMAT_JSON(CompressedCap64r, CC64R);
    j.ch(',');
    EMIT_FORMAT_JSON(CompressedCap128, CC128);
    j.ch(',');
    EMIT_FORMAT_JSON(CompressedCap128m, CC128M);
    j.str("},\"rv32yApTable\":{");
    write_rv32y_ap_table(j, 0);
    j.ch(',');
    write_rv32y_ap_table(j, 1);
    j.str("}}");
    g_metadata[j.pos] = '\0';
    g_metadata_len = j.pos;
}

#define DISPATCH(fmt, fn, ...)                                                                                         \
    switch (fmt) {                                                                                                     \
    case CC_FMT_RV64Y: return fn<CompressedCap128r>(__VA_ARGS__);                                                      \
    case CC_FMT_RV32Y: return fn<CompressedCap64r>(__VA_ARGS__);                                                       \
    case CC_FMT_CC128: return fn<CompressedCap128>(__VA_ARGS__);                                                       \
    case CC_FMT_CC128M: return fn<CompressedCap128m>(__VA_ARGS__);                                                     \
    default: return fn<CompressedCap128r>(__VA_ARGS__);                                                                \
    }

template <typename CC> static uint64_t do_bounds_addr(uint64_t addr) {
    return static_cast<uint64_t>(CC::cap_bounds_address(static_cast<typename CC::addr_t>(addr & CC::MAX_ADDR)));
}

extern "C" {

WASM_EXPORT CheriWasmResult* cc_result_ptr() { return &g_result; }

WASM_EXPORT const char* cc_metadata_ptr() {
    build_metadata_once();
    return g_metadata;
}

WASM_EXPORT uint32_t cc_metadata_len() {
    build_metadata_once();
    return g_metadata_len;
}

WASM_EXPORT void cc_decode(uint32_t fmt, uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits,
                           uint32_t is_mem_xor) {
    DISPATCH(fmt, do_decode, pesbt, addr, tag, lvbits, is_mem_xor);
}

WASM_EXPORT void cc_compute_bounds(uint32_t fmt, uint64_t req_base, uint64_t len_lo, uint32_t len_hi,
                                   uint32_t lvbits) {
    DISPATCH(fmt, do_compute_bounds, req_base, len_lo, len_hi, lvbits);
}

WASM_EXPORT uint32_t cc_is_representable(uint32_t fmt, uint64_t pesbt, uint64_t cur_addr, uint64_t new_addr,
                                         uint32_t lvbits, uint32_t precise) {
    DISPATCH(fmt, do_is_representable, pesbt, cur_addr, new_addr, lvbits, precise);
}

WASM_EXPORT uint64_t cc_bounds_addr(uint32_t fmt, uint64_t addr) {
    DISPATCH(fmt, do_bounds_addr, addr);
}

WASM_EXPORT uint64_t cc_legalize_perms(uint32_t fmt, uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits,
                                       uint64_t req_perms) {
    DISPATCH(fmt, do_legalize_perms, pesbt, addr, tag, lvbits, req_perms);
}

WASM_EXPORT uint64_t cc_set_perms(uint32_t fmt, uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits,
                                  uint64_t req_perms, uint32_t preserve_sw) {
    DISPATCH(fmt, do_set_perms, pesbt, addr, tag, lvbits, req_perms, preserve_sw);
}

WASM_EXPORT uint64_t cc_and_perms(uint32_t fmt, uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits,
                                  uint64_t perm_mask) {
    DISPATCH(fmt, do_and_perms, pesbt, addr, tag, lvbits, perm_mask);
}

WASM_EXPORT uint64_t cc_toggle_perm(uint32_t fmt, uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits,
                                    uint64_t perm_bit, uint32_t enable) {
    DISPATCH(fmt, do_toggle_perm, pesbt, addr, tag, lvbits, perm_bit, enable);
}

WASM_EXPORT uint64_t cc_set_sw_perms(uint32_t fmt, uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits,
                                     uint32_t sw_perms) {
    DISPATCH(fmt, do_set_sw_perms, pesbt, addr, tag, lvbits, sw_perms);
}

WASM_EXPORT uint64_t cc_set_level(uint32_t fmt, uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits,
                                  uint32_t level) {
    DISPATCH(fmt, do_set_level, pesbt, addr, tag, lvbits, level);
}

WASM_EXPORT uint64_t cc_set_addr(uint32_t fmt, uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits,
                                 uint64_t new_addr) {
    DISPATCH(fmt, do_set_addr, pesbt, addr, tag, lvbits, new_addr);
}

WASM_EXPORT uint64_t cc_set_bounds(uint32_t fmt, uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits,
                                   uint64_t len_lo, uint32_t len_hi, uint32_t exact_only) {
    DISPATCH(fmt, do_set_bounds, pesbt, addr, tag, lvbits, len_lo, len_hi, exact_only);
}

WASM_EXPORT uint64_t cc_set_mode(uint32_t fmt, uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits,
                                 uint32_t mode) {
    DISPATCH(fmt, do_set_mode, pesbt, addr, tag, lvbits, mode);
}

WASM_EXPORT uint64_t cc_set_otype(uint32_t fmt, uint64_t pesbt, uint64_t addr, uint32_t tag, uint32_t lvbits,
                                  uint32_t otype, uint32_t check_sealed) {
    DISPATCH(fmt, do_set_otype, pesbt, addr, tag, lvbits, otype, check_sealed);
}

} // extern "C"
