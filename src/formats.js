// UI metadata and helpers layered on top of C-generated constants from
// src/generated/cc_constants.js (produced directly from cheri-compressed-cap).

import {
  CC128_MEM_XOR_MASK,
  CC128_PERM_BITS,
  CC128M_PERM_BITS,
  FORMATS,
  OTYPES,
  RV32Y_AP_TABLE,
  RVY_PERM_BITS,
} from './generated/cc_constants.js';

export {
  CC128_MEM_XOR_MASK,
  CC128_PERM_BITS,
  CC128M_PERM_BITS,
  FORMATS,
  OTYPES,
  RV32Y_AP_TABLE,
  RVY_PERM_BITS,
};

export const RV64Y_PERMS = [
  { key: 'C', name: 'Cap (C)', desc: 'Tagged caps (requires R or W)', requiresLevels: false },
  { key: 'W', name: 'Write (W)', desc: 'Store data', requiresLevels: false },
  { key: 'R', name: 'Read (R)', desc: 'Load data', requiresLevels: false },
  { key: 'X', name: 'Execute (X)', desc: 'Instruction fetch', requiresLevels: false },
  { key: 'ASR', name: 'ASR', desc: 'System regs (requires X)', requiresLevels: false },
  { key: 'LM', name: 'LM', desc: 'Load Mutable (requires C + R)', requiresLevels: false },
  { key: 'LG', name: 'LG', desc: 'Load Global (requires C + R)', requiresLevels: true },
  { key: 'SL', name: 'SL', desc: 'Store Local (requires C + W)', requiresLevels: true },
];

export function decodeRv32yApM(apm5, lvbits = 1) {
  const lv = lvbits ? 1 : 0;
  const entry = RV32Y_AP_TABLE[lv][Number(BigInt(apm5) & 0x1fn)];
  if (!entry.valid) {
    return {
      ...entry,
      reserved: true,
      label: `Reserved (Q${entry.quadrant}.${entry.field}${lv ? '' : ', lvbits=0'})`,
    };
  }
  const keys = lv ? ['R', 'W', 'X', 'C', 'LM', 'LG', 'SL', 'ASR'] : ['R', 'W', 'X', 'C', 'LM', 'ASR'];
  const active = keys.filter(k => Boolean(entry.perms & RVY_PERM_BITS[k]));
  const permStr = active.length ? active.join('+') : 'NONE';
  const modeStr = entry.mode === null ? '' : (entry.mode === 0 ? ' (Cap)' : ' (Int)');
  return { ...entry, reserved: false, label: `${permStr}${modeStr}` };
}

export function morelloBoundsAddr(addr) {
  let c = addr & 0x00ffffffffffffffn;
  if (c & (1n << 55n)) c |= 0xff00000000000000n;
  return c;
}

export function getBitFields(fmtId, ef, lvbits = 1) {
  const lv = lvbits ? 1 : 0;
  const f = FORMATS[fmtId].fields;
  const seg = (name, range, cls, desc) => ({ name, hi: range.hi, lo: range.lo, cls, desc });

  if (fmtId === 'rv64y') {
    const base = [
      seg('SDP', f.SDP, 'fld-sdp', 'Software-Defined Permissions'),
      ...(lv
        ? [
            seg('Res1', f.RESERVED1, 'fld-res', 'Reserved1 (must be 0)'),
            seg('AP', f.AP, 'fld-ap', 'Architectural Perms: SL,LG,LM,ASR,X,R,W,C'),
          ]
        : [
            { name: 'Res1', hi: f.RESERVED1.hi, lo: f.AP.hi - 1, cls: 'fld-res', desc: 'Reserved (includes AP[7:6] without Zylevels1)' },
            { name: 'AP', hi: f.AP.hi - 2, lo: f.AP.lo, cls: 'fld-ap', desc: 'Architectural Perms: LM,ASR,X,R,W,C' },
          ]),
      seg('P', f.MODE, 'fld-mode', 'Pointer Mode (0=Cap, 1=Int, valid if X=1)'),
      lv
        ? seg('G', f.LEVEL, 'fld-gl', 'Global flag (Zylevels1)')
        : seg('Res', f.LEVEL, 'fld-res', 'Reserved 0 (G requires Zylevels1)'),
      seg('Reserved0', f.RESERVED0, 'fld-res', 'Reserved0 (must be 0)'),
      seg('CT', f.OTYPE, 'fld-ct', 'Cap Type (0=Unsealed, 1=Sentry)'),
      seg('EF', f.EF, 'fld-ef', 'Exponent Format (1 => E=0, 0 => internal E)'),
    ];
    if (ef === 1) {
      return [...base,
        seg('T[11:0]', f.EXP_ZERO_TOP, 'fld-t', 'Top mantissa bits [11:0]'),
        seg('B[13:0]', f.EXP_ZERO_BOTTOM, 'fld-b', 'Base mantissa bits [13:0]'),
      ];
    }
    return [...base,
      seg('T[11:3]', f.EXP_NONZERO_TOP, 'fld-t', 'Top mantissa bits [11:3]'),
      seg('TE', f.TE, 'fld-exp', 'Exponent high bits'),
      seg('B[13:3]', f.EXP_NONZERO_BOTTOM, 'fld-b', 'Base mantissa bits [13:3]'),
      seg('BE', f.BE, 'fld-exp', 'Exponent low bits'),
    ];
  }

  if (fmtId === 'rv32y') {
    const base = [
      seg('SDP', f.SDP, 'fld-sdp', 'Software-Defined Permissions'),
      seg('AP', f.AP_M, 'fld-ap', 'Compressed 4-Quadrant Perms + P bit'),
      lv
        ? seg('G', f.LEVEL, 'fld-gl', 'Global flag (Zylevels1)')
        : seg('Res', f.LEVEL, 'fld-res', 'Reserved 0 (G requires Zylevels1)'),
      { name: 'Res', hi: f.RESERVED1.hi, lo: f.RESERVED0.lo, cls: 'fld-res', desc: 'Reserved' },
      seg('CT', f.OTYPE, 'fld-ct', 'Cap Type (0=Unsealed, 1=Sentry)'),
      seg('EF', f.EF, 'fld-ef', 'Exponent Format (1 => E=0, 0 => internal E)'),
      seg('LE', f.LEN_MSB, ef === 1 ? 'fld-t' : 'fld-exp', ef === 1 ? 'Length MSB (when EF=1)' : 'Exponent MSB (when EF=0)'),
    ];
    if (ef === 1) {
      return [...base,
        seg('T[7:0]', f.EXP_ZERO_TOP, 'fld-t', 'Top mantissa bits [7:0]'),
        seg('B[9:0]', f.EXP_ZERO_BOTTOM, 'fld-b', 'Base mantissa bits [9:0]'),
      ];
    }
    return [...base,
      seg('T[7:2]', f.EXP_NONZERO_TOP, 'fld-t', 'Top mantissa bits [7:2]'),
      seg('TE', f.TE, 'fld-exp', 'Exponent high bits'),
      seg('B[9:2]', f.EXP_NONZERO_BOTTOM, 'fld-b', 'Base mantissa bits [9:2]'),
      seg('BE', f.BE, 'fld-exp', 'Exponent low bits'),
    ];
  }

  if (fmtId === 'cc128m') {
    const base = [
      { name: 'HWPERMS[17:6]', hi: f.ALL_PERMS.hi, lo: f.UPERMS.hi + 1, cls: 'fld-ap', desc: 'Morello HW Perms' },
      seg('U[3:0]', f.UPERMS, 'fld-sdp', 'Embedded User Permissions'),
      { name: 'Ex/G', hi: f.UPERMS.lo - 1, lo: f.ALL_PERMS.lo, cls: 'fld-mode', desc: 'Executive & Global' },
      seg('OTYPE', f.OTYPE, 'fld-ct', 'Object Type (0=Unsealed, 1=RB, 2=LPB, 3=LB)'),
      seg('IE', f.IE, 'fld-ef', 'In-memory IE (1 => E=0, 0 => inverted internal E)'),
    ];
    if (ef === 1) {
      return [...base,
        seg('T[13:0]', f.EXP_ZERO_TOP, 'fld-t', 'Top mantissa [13:0]'),
        seg('B[15:0]', f.EXP_ZERO_BOTTOM, 'fld-b', 'Base mantissa [15:0]'),
      ];
    }
    return [...base,
      seg('T[13:3]', f.EXP_NONZERO_TOP, 'fld-t', 'Top mantissa [13:3]'),
      seg('~TE', f.TE, 'fld-exp', 'Inverted Exponent high bits'),
      seg('B[15:3]', f.EXP_NONZERO_BOTTOM, 'fld-b', 'Base mantissa [15:3]'),
      seg('~BE', f.BE, 'fld-exp', 'Inverted Exponent low bits'),
    ];
  }

  const base = [
    seg('UPERMS', f.UPERMS, 'fld-sdp', 'User Permissions'),
    seg('HWPERMS', f.HWPERMS, 'fld-ap', 'Hardware Permissions'),
    seg('Res', f.RESERVED, 'fld-res', 'Reserved'),
    seg('FLG', f.FLAGS, 'fld-mode', 'Flags / Mode bit'),
    seg('OTYPE', f.OTYPE, 'fld-ct', 'Object Type'),
    seg('IE', f.IE, 'fld-ef', 'Internal Exponent (0 => E=0, 1 => internal E)'),
  ];
  if (ef === 1) {
    return [...base,
      seg('T[11:0]', f.EXP_ZERO_TOP, 'fld-t', 'Top mantissa [11:0]'),
      seg('B[13:0]', f.EXP_ZERO_BOTTOM, 'fld-b', 'Base mantissa [13:0]'),
    ];
  }
  return [...base,
    seg('T[11:3]', f.EXP_NONZERO_TOP, 'fld-t', 'Top mantissa [11:3]'),
    seg('TE', f.TE, 'fld-exp', 'Exponent high bits'),
    seg('B[13:3]', f.EXP_NONZERO_BOTTOM, 'fld-b', 'Base mantissa [13:3]'),
    seg('BE', f.BE, 'fld-exp', 'Exponent low bits'),
  ];
}
