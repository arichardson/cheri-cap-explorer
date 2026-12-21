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

const FIELD_TARGETS = Object.freeze({
  sdp: ['perms', 'sdp'],
  uperms: ['perms', 'sdp'],
  ap: ['perms'],
  hwperms: ['perms'],
  level: ['perms'],
  mode: ['mode', 'perms'],
  flags: ['mode', 'perms'],
  exg: ['mode', 'perms'],
  otype: ['type'],
  ef: ['exp', 'gran', 'base', 'top', 'rep'],
  le: ['exp', 'gran', 'base', 'top', 'rep'],
  te: ['exp', 'gran', 'base', 'top', 'rep'],
  be: ['exp', 'gran', 'base', 'top', 'rep'],
  top: ['top', 'length', 'bt'],
  bottom: ['base', 'length', 'bt', 'rep'],
  res: ['reserved'],
  res0: ['reserved'],
  res1: ['reserved'],
});

export function getBitFields(fmtId, ef, lvbits = 1) {
  const lv = lvbits ? 1 : 0;
  const f = FORMATS[fmtId].fields;
  const seg = (id, name, shortName, range, cls, desc) => ({
    id,
    name,
    shortName,
    hi: range.hi,
    lo: range.lo,
    cls,
    desc,
    targets: FIELD_TARGETS[id] || [],
  });

  if (fmtId === 'rv64y') {
    const base = [
      seg('sdp', 'SDP', 'SDP', f.SDP, 'fld-sdp', 'Software-Defined Permissions'),
      ...(lv
        ? [
            seg('res1', 'Res1', 'R1', f.RESERVED1, 'fld-res', 'Reserved1 (must be 0)'),
            seg('ap', 'AP', 'AP', f.AP, 'fld-ap', 'Architectural Perms: SL,LG,LM,ASR,X,R,W,C'),
          ]
        : [
            seg('res1', 'Res1', 'R1', { hi: f.RESERVED1.hi, lo: f.AP.hi - 1 }, 'fld-res', 'Reserved (includes AP[7:6] without Zylevels1)'),
            seg('ap', 'AP', 'AP', { hi: f.AP.hi - 2, lo: f.AP.lo }, 'fld-ap', 'Architectural Perms: LM,ASR,X,R,W,C'),
          ]),
      seg('mode', 'P', 'P', f.MODE, 'fld-mode', 'Pointer Mode (0=Cap, 1=Int, valid if X=1)'),
      lv
        ? seg('level', 'G', 'G', f.LEVEL, 'fld-gl', 'Global flag (Zylevels1)')
        : seg('res', 'Res', 'R', f.LEVEL, 'fld-res', 'Reserved 0 (G requires Zylevels1)'),
      seg('res0', 'Reserved0', 'R0', f.RESERVED0, 'fld-res', 'Reserved0 (must be 0)'),
      seg('otype', 'CT', 'CT', f.OTYPE, 'fld-ct', 'Cap Type (0=Unsealed, 1=Sentry)'),
      seg('ef', 'EF', 'EF', f.EF, 'fld-ef', 'Exponent Format (1 => E=0, 0 => internal E)'),
    ];
    if (ef === 1) {
      return [...base,
        seg('top', 'T[11:0]', 'T', f.EXP_ZERO_TOP, 'fld-t', 'Top mantissa bits [11:0]'),
        seg('bottom', 'B[13:0]', 'B', f.EXP_ZERO_BOTTOM, 'fld-b', 'Base mantissa bits [13:0]'),
      ];
    }
    return [...base,
      seg('top', 'T[11:3]', 'T', f.EXP_NONZERO_TOP, 'fld-t', 'Top mantissa bits [11:3]'),
      seg('te', 'TE', 'TE', f.TE, 'fld-exp', 'Exponent high bits'),
      seg('bottom', 'B[13:3]', 'B', f.EXP_NONZERO_BOTTOM, 'fld-b', 'Base mantissa bits [13:3]'),
      seg('be', 'BE', 'BE', f.BE, 'fld-exp', 'Exponent low bits'),
    ];
  }

  if (fmtId === 'rv32y') {
    const base = [
      seg('sdp', 'SDP', 'SD', f.SDP, 'fld-sdp', 'Software-Defined Permissions'),
      seg('ap', 'AP', 'AP', f.AP_M, 'fld-ap', 'Compressed 4-Quadrant Perms + P bit'),
      lv
        ? seg('level', 'G', 'G', f.LEVEL, 'fld-gl', 'Global flag (Zylevels1)')
        : seg('res', 'Res', 'R', f.LEVEL, 'fld-res', 'Reserved 0 (G requires Zylevels1)'),
      seg('res0', 'Res', 'R', { hi: f.RESERVED1.hi, lo: f.RESERVED0.lo }, 'fld-res', 'Reserved'),
      seg('otype', 'CT', 'CT', f.OTYPE, 'fld-ct', 'Cap Type (0=Unsealed, 1=Sentry)'),
      seg('ef', 'EF', 'EF', f.EF, 'fld-ef', 'Exponent Format (1 => E=0, 0 => internal E)'),
      seg('le', 'LE', 'LE', f.LEN_MSB, ef === 1 ? 'fld-t' : 'fld-exp', ef === 1 ? 'Length MSB (when EF=1)' : 'Exponent MSB (when EF=0)'),
    ];
    if (ef === 1) {
      return [...base,
        seg('top', 'T[7:0]', 'T', f.EXP_ZERO_TOP, 'fld-t', 'Top mantissa bits [7:0]'),
        seg('bottom', 'B[9:0]', 'B', f.EXP_ZERO_BOTTOM, 'fld-b', 'Base mantissa bits [9:0]'),
      ];
    }
    return [...base,
      seg('top', 'T[7:2]', 'T', f.EXP_NONZERO_TOP, 'fld-t', 'Top mantissa bits [7:2]'),
      seg('te', 'TE', 'TE', f.TE, 'fld-exp', 'Exponent high bits'),
      seg('bottom', 'B[9:2]', 'B', f.EXP_NONZERO_BOTTOM, 'fld-b', 'Base mantissa bits [9:2]'),
      seg('be', 'BE', 'BE', f.BE, 'fld-exp', 'Exponent low bits'),
    ];
  }

  if (fmtId === 'cc128m') {
    const base = [
      seg('hwperms', 'HWPERMS[17:6]', 'HW', { hi: f.ALL_PERMS.hi, lo: f.UPERMS.hi + 1 }, 'fld-ap', 'Morello HW Perms'),
      seg('uperms', 'U[3:0]', 'U', f.UPERMS, 'fld-sdp', 'Embedded User Permissions'),
      seg('exg', 'Ex/G', 'EG', { hi: f.UPERMS.lo - 1, lo: f.ALL_PERMS.lo }, 'fld-mode', 'Executive & Global'),
      seg('otype', 'OTYPE', 'OT', f.OTYPE, 'fld-ct', 'Object Type (0=Unsealed, 1=RB, 2=LPB, 3=LB)'),
      seg('ef', 'IE', 'IE', f.IE, 'fld-ef', 'In-memory IE (1 => E=0, 0 => inverted internal E)'),
    ];
    if (ef === 1) {
      return [...base,
        seg('top', 'T[13:0]', 'T', f.EXP_ZERO_TOP, 'fld-t', 'Top mantissa [13:0]'),
        seg('bottom', 'B[15:0]', 'B', f.EXP_ZERO_BOTTOM, 'fld-b', 'Base mantissa [15:0]'),
      ];
    }
    return [...base,
      seg('top', 'T[13:3]', 'T', f.EXP_NONZERO_TOP, 'fld-t', 'Top mantissa [13:3]'),
      seg('te', '~TE', 'TE', f.TE, 'fld-exp', 'Inverted Exponent high bits'),
      seg('bottom', 'B[15:3]', 'B', f.EXP_NONZERO_BOTTOM, 'fld-b', 'Base mantissa [15:3]'),
      seg('be', '~BE', 'BE', f.BE, 'fld-exp', 'Inverted Exponent low bits'),
    ];
  }

  const base = [
    seg('uperms', 'UPERMS', 'U', f.UPERMS, 'fld-sdp', 'User Permissions'),
    seg('hwperms', 'HWPERMS', 'HW', f.HWPERMS, 'fld-ap', 'Hardware Permissions'),
    seg('res', 'Res', 'R', f.RESERVED, 'fld-res', 'Reserved'),
    seg('flags', 'FLG', 'F', f.FLAGS, 'fld-mode', 'Flags / Mode bit'),
    seg('otype', 'OTYPE', 'OT', f.OTYPE, 'fld-ct', 'Object Type'),
    seg('ef', 'IE', 'IE', f.IE, 'fld-ef', 'Internal Exponent (0 => E=0, 1 => internal E)'),
  ];
  if (ef === 1) {
    return [...base,
      seg('top', 'T[11:0]', 'T', f.EXP_ZERO_TOP, 'fld-t', 'Top mantissa [11:0]'),
      seg('bottom', 'B[13:0]', 'B', f.EXP_ZERO_BOTTOM, 'fld-b', 'Base mantissa [13:0]'),
    ];
  }
  return [...base,
    seg('top', 'T[11:3]', 'T', f.EXP_NONZERO_TOP, 'fld-t', 'Top mantissa [11:3]'),
    seg('te', 'TE', 'TE', f.TE, 'fld-exp', 'Exponent high bits'),
    seg('bottom', 'B[13:3]', 'B', f.EXP_NONZERO_BOTTOM, 'fld-b', 'Base mantissa [13:3]'),
    seg('be', 'BE', 'BE', f.BE, 'fld-exp', 'Exponent low bits'),
  ];
}

export function getHexFieldMap(fmtId, ef, lvbits = 1) {
  const fmt = FORMATS[fmtId];
  const fields = getBitFields(fmtId, ef, lvbits);
  const map = [];
  for (let i = 0; i < fmt.hexDigits; i++) {
    const nibHi = fmt.xlen - 1 - i * 4;
    const nibLo = nibHi - 3;
    const counts = new Map();
    const fieldIds = [];
    for (const f of fields) {
      const ovHi = Math.min(f.hi, nibHi);
      const ovLo = Math.max(f.lo, nibLo);
      if (ovHi < ovLo) continue;
      if (!fieldIds.includes(f.id)) fieldIds.push(f.id);
      const w = ovHi - ovLo + 1;
      const cur = counts.get(f.cls) || 0;
      counts.set(f.cls, cur + w);
    }
    let bestCls = 'fld-res';
    let bestCount = -1;
    for (const [cls, count] of counts.entries()) {
      if (count > bestCount || (count === bestCount && bestCls === 'fld-res' && cls !== 'fld-res')) {
        bestCls = cls;
        bestCount = count;
      }
    }
    map.push({ cls: bestCls, fieldIds });
  }
  return map;
}
