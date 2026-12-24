// Capability presets and instruction effect simulation backed directly by
// cheri-compressed-cap WASM mutators.

import { fmtHex, parseNumInput } from './format.js';
import {
  CC128_PERM_BITS,
  CC128M_PERM_BITS,
  FORMATS,
  OTYPES,
  RVY_PERM_BITS,
  decodeRv32yApM,
} from './formats.js';
import {
  STATUS,
  andPerms,
  computeBoundsEncoding,
  decodeCapability,
  makeInfiniteCap,
  replaceBoundsBits,
  setAddr,
  setBounds,
  setMode,
  setOtype,
  setPerms,
} from './wasm.js';

function maskFromKeys(list, keys) {
  let mask = 0;
  for (const p of list) {
    if (keys.includes(p.key)) mask |= p.mask;
  }
  return mask;
}

function rvyMask(keys, lvbits) {
  let mask = 0;
  for (const k of keys) {
    if (!lvbits && (k === 'LG' || k === 'SL' || k === 'G')) continue;
    mask |= RVY_PERM_BITS[k] || 0;
  }
  return mask;
}

export function buildPreset(fmtId, name, lvbits = 1) {
  const fmt = FORMATS[fmtId];
  const f = fmt.fields;
  const lv = lvbits ? 1 : 0;
  const inf = makeInfiniteCap(fmtId, lv);

  if (name === 'infinite') {
    return { metaRaw: inf.metaRaw, addr: 0n, tag: true };
  }
  if (name === 'null') {
    return { metaRaw: fmt.nullMeta, addr: 0n, tag: false };
  }

  const withBoundsAndPerms = (base, len, addr, permMask, otype = null) => {
    const enc = computeBoundsEncoding(fmtId, base, len, lv);
    let m = replaceBoundsBits(fmtId, inf.metaRaw, enc.boundsBits);
    if (permMask !== null) {
      const preserveSw = fmtId !== 'cc128m';
      m = setPerms(fmtId, m, addr, true, lv, permMask, preserveSw).cap.metaRaw;
    }
    if (otype !== null) {
      m = setOtype(fmtId, m, addr, true, lv, otype, false).cap.metaRaw;
    }
    return { metaRaw: m, addr, tag: true };
  };

  if (name === 'stack') {
    const base = fmtId === 'rv32y' ? 0x7fffe000n : 0x0000003fffffe000n;
    const permMask = (fmtId === 'rv64y' || fmtId === 'rv32y')
      ? rvyMask(['R', 'W', 'C', 'LM', 'LG', 'SL', 'G'], lv)
      : (fmtId === 'cc128m'
        ? maskFromKeys(CC128M_PERM_BITS, ['R', 'W', 'LC', 'SC', 'SL', 'ML', 'G'])
        : maskFromKeys(CC128_PERM_BITS, ['G', 'R', 'W', 'LC', 'SC', 'SL']));
    return withBoundsAndPerms(base, 0x1000n, base + 0xf80n, permMask);
  }
  if (name === 'unaligned') {
    const base = fmtId === 'rv32y' ? 0x10000003n : 0x0000000010000003n;
    const len = fmtId === 'rv32y' ? 0x5555n : 0x12345n;
    const permMask = (fmtId === 'rv64y' || fmtId === 'rv32y')
      ? rvyMask(['R', 'W', 'C', 'LM', 'G'], lv)
      : (fmtId === 'cc128m'
        ? maskFromKeys(CC128M_PERM_BITS, ['R', 'W', 'LC', 'SC', 'ML', 'G'])
        : null);
    const addr = fmtId === 'cc128m' ? (0x4200000000000000n | base) : base;
    return withBoundsAndPerms(base, len, addr, permMask);
  }
  if (name === 'oob') {
    const base = fmtId === 'rv32y' ? 0x20000000n : 0x0000000080000000n;
    const len = 0x10000n;
    return withBoundsAndPerms(base, len, base + len + 0x2400n, null);
  }
  if (name === 'sentry') {
    const base = fmtId === 'rv32y' ? 0x80000000n : 0x0000000080001000n;
    const permMask = (fmtId === 'rv64y' || fmtId === 'rv32y')
      ? rvyMask(['R', 'X', 'C', 'LM', 'LG', 'G'], lv)
      : (fmtId === 'cc128m'
        ? maskFromKeys(CC128M_PERM_BITS, ['R', 'X', 'LC', 'ML', 'Exec', 'G'])
        : maskFromKeys(CC128_PERM_BITS, ['G', 'X', 'R', 'LC']));
    const res = withBoundsAndPerms(base, 0x4000n, base + 0x40n, permMask, OTYPES[fmtId].SENTRY);
    if (fmtId === 'rv64y' || fmtId === 'rv32y') {
      res.metaRaw = setMode(fmtId, res.metaRaw, res.addr, true, lv, 0).cap.metaRaw;
    }
    return res;
  }

  // malformed
  const setBits = (v, hi, lo, fv) => {
    const w = BigInt(hi - lo + 1);
    const mask = ((1n << w) - 1n) << BigInt(lo);
    return (v & ~mask) | ((BigInt(fv) << BigInt(lo)) & mask);
  };
  let metaRaw;
  if (fmtId === 'rv64y' || fmtId === 'rv32y') {
    metaRaw = 0x10n;
  } else if (fmtId === 'cc128m') {
    const enc55 = 55n ^ 0x3fn;
    metaRaw = setBits(setBits(0n, f.TE.hi, f.TE.lo, enc55 >> 3n), f.BE.hi, f.BE.lo, enc55 & 7n);
  } else {
    metaRaw = setBits(setBits(setBits(0n, f.IE.hi, f.IE.lo, 1n), f.TE.hi, f.TE.lo, 6n), f.BE.hi, f.BE.lo, 4n) | 0x20n;
  }
  return { metaRaw, addr: 0x1000n, tag: false };
}

function statusDetagReason(status, cap, next, fmt) {
  switch (status) {
    case STATUS.SEALED: return 'Source capability is sealed';
    case STATUS.MALFORMED: return 'Source capability has malformed bounds';
    case STATUS.MORELLO_SIGN_CHANGE: return 'Morello bit-55 sign change makes address unrepresentable';
    case STATUS.UNREPRESENTABLE:
      return `Address ${fmtHex(next.addr, fmt.hexDigits)} is outside representable range [${fmtHex(cap.bounds.repMin, fmt.hexDigits)}, ${fmtHex(cap.bounds.repMax, fmt.hexDigits)})`;
    case STATUS.MONOTONICITY: return 'Monotonicity violation: requested bounds exceed parent bounds';
    case STATUS.INEXACT:
      return `Inexact bounds (align 2^${next.bounds.alignBits}): SCBNDS cleared tag. Use SCBNDSR for rounded bounds.`;
    case STATUS.ALREADY_SEALED: return 'Already sealed';
    case STATUS.MORELLO_TBI_BOUND: return 'Morello TBI flags cleared tag when narrowing from large bounds';
    default: return null;
  }
}

export function simulateInstruction(cap, op, params = {}, lvbits = 1) {
  const fmt = FORMATS[cap.fmtId];
  const lv = lvbits ? 1 : 0;
  const notes = [];
  let detaggedReason = null;
  let next = cap;

  const recordStatus = (status, nextCap) => {
    const reason = statusDetagReason(status, cap, nextCap, fmt);
    if (reason) {
      if (cap.tag && !nextCap.tag) detaggedReason = reason;
      notes.push(reason);
    }
  };

  if (op === 'SCADDR' || op === 'CADDI') {
    const target = op === 'CADDI'
      ? (cap.addr + BigInt(params.imm || 0n)) & fmt.addrMask
      : (BigInt(params.addr || 0n) & fmt.addrMask);
    const res = setAddr(cap.fmtId, cap.metaRaw, cap.addr, cap.tag, lv, target);
    next = res.cap;
    recordStatus(res.status, next);
    if (res.status === STATUS.OK) {
      notes.push(`Address updated to ${fmtHex(next.addr, fmt.hexDigits)} (representable)`);
    }
  } else if (op === 'SCBNDS' || op === 'SCBNDSR') {
    const reqLen = BigInt(params.length || 0n);
    const res = setBounds(cap.fmtId, cap.metaRaw, cap.addr, cap.tag, lv, reqLen, op === 'SCBNDS');
    next = res.cap;
    recordStatus(res.status, next);
    if (res.status === STATUS.OK) {
      notes.push(res.exact
        ? `Exact bounds [${fmtHex(next.bounds.base, fmt.hexDigits)}, ${fmtHex(next.bounds.top, fmt.hexDigits)}) (E=${next.bounds.E})`
        : `Rounded bounds [${fmtHex(next.bounds.base, fmt.hexDigits)}, ${fmtHex(next.bounds.top, fmt.hexDigits)}) (E=${next.bounds.E})`);
    }
  } else if (op === 'ACPERM') {
    const mask = BigInt(params.mask ?? 0n);
    const res = andPerms(cap.fmtId, cap.metaRaw, cap.addr, cap.tag, lv, mask);
    next = res.cap;
    recordStatus(res.status, next);
    if (cap.fmtId === 'rv64y') {
      notes.push(`ACPERM masked & legalized (mask=${fmtHex(mask, 0)})`);
    } else if (cap.fmtId === 'rv32y') {
      notes.push(`RV32Y AP,M -> 0x${next.meta.apm.toString(16).padStart(2, '0')} (${decodeRv32yApM(next.meta.apm, lv).label})`);
    } else if (cap.fmtId === 'cc128m') {
      notes.push(`Morello PERMS masked to 0x${next.meta.permsMask.toString(16).padStart(5, '0')}`);
    } else {
      notes.push(`HWPERMS masked to 0x${next.meta.hwperms.toString(16).padStart(3, '0')}`);
    }
  } else if (op === 'SCMODE') {
    const newMode = Number(params.mode || 0) ? 1 : 0;
    const res = setMode(cap.fmtId, cap.metaRaw, cap.addr, cap.tag, lv, newMode);
    next = res.cap;
    if (res.status === STATUS.SEALED) {
      recordStatus(res.status, next);
    } else if (res.status === STATUS.NO_EXEC) {
      notes.push('No-op: X perm absent, P remains 0');
    } else if (cap.fmtId === 'rv64y' || cap.fmtId === 'rv32y') {
      notes.push(`Mode -> ${newMode === 0 ? 'Cap (0)' : 'Int (1)'}`);
    } else if (cap.fmtId === 'cc128m') {
      notes.push(`Morello Executive -> ${newMode}`);
    } else {
      notes.push(`FLAGS -> ${newMode}`);
    }
  } else if (op === 'SENTRY') {
    const res = setOtype(cap.fmtId, cap.metaRaw, cap.addr, cap.tag, lv, OTYPES[cap.fmtId].SENTRY, true);
    next = res.cap;
    recordStatus(res.status, next);
    if (res.status === STATUS.OK) {
      notes.push(`Sealed as Sentry (OTYPE=0x${OTYPES[cap.fmtId].SENTRY.toString(16)})`);
    }
  } else if (op === 'CLRTAG') {
    next = decodeCapability(cap.fmtId, cap.metaRaw, cap.addr, false, { lvbits: lv });
    detaggedReason = 'Validity tag cleared';
    notes.push('Validity tag cleared');
  }

  return { next, notes, detaggedReason, metaXorDiff: cap.metaRaw ^ next.metaRaw, addrXorDiff: cap.addr ^ next.addr };
}

const MNEMONIC_MAP = Object.freeze({
  caddi: 'CADDI',
  cincoffset: 'CADDI',
  cincoffsetimm: 'CADDI',
  cadd: 'CADDI',
  cinc: 'CADDI',
  addi: 'CADDI',
  add: 'CADDI',
  scaddr: 'SCADDR',
  csetaddr: 'SCADDR',
  setaddr: 'SCADDR',
  scvalue: 'SCADDR',
  csetvalue: 'SCADDR',
  scbnds: 'SCBNDS',
  scbndsi: 'SCBNDS',
  csetbounds: 'SCBNDS',
  csetboundsimm: 'SCBNDS',
  csetboundsexact: 'SCBNDS',
  setbounds: 'SCBNDS',
  scbndsr: 'SCBNDSR',
  csetboundsround: 'SCBNDSR',
  setboundsround: 'SCBNDSR',
  acperm: 'ACPERM',
  candperm: 'ACPERM',
  andperm: 'ACPERM',
  scmode: 'SCMODE',
  csetflags: 'SCMODE',
  setmode: 'SCMODE',
  sentry: 'SENTRY',
  csealentry: 'SENTRY',
  sealentry: 'SENTRY',
  clrtag: 'CLRTAG',
  ccleartag: 'CLRTAG',
  cleartag: 'CLRTAG',
});

function buildPermLookup(fmtId) {
  const map = new Map();
  if (fmtId === 'rv64y' || fmtId === 'rv32y') {
    for (const [k, v] of Object.entries(RVY_PERM_BITS)) {
      map.set(k.toLowerCase(), BigInt(v));
    }
    map.set('read', BigInt(RVY_PERM_BITS.R));
    map.set('write', BigInt(RVY_PERM_BITS.W));
    map.set('exec', BigInt(RVY_PERM_BITS.X));
    map.set('execute', BigInt(RVY_PERM_BITS.X));
    map.set('cap', BigInt(RVY_PERM_BITS.C));
  } else if (fmtId === 'cc128m') {
    for (const p of CC128M_PERM_BITS) {
      map.set(p.key.toLowerCase(), BigInt(p.mask));
    }
  } else {
    for (const p of CC128_PERM_BITS) {
      map.set(p.key.toLowerCase(), BigInt(p.mask));
    }
  }
  return map;
}

function parsePermsMask(rawExpr, fmtId) {
  const trimmed = (rawExpr || '').trim();
  if (!trimmed) return null;
  const num = parseNumInput(trimmed);
  if (num !== null) return num;
  if (/^(none|0)$/i.test(trimmed)) return 0n;
  const lookup = buildPermLookup(fmtId);
  const tokens = trimmed.split(/[\s|+]+/).filter(Boolean);
  if (!tokens.length) return null;
  let mask = 0n;
  for (const tok of tokens) {
    const bit = lookup.get(tok.toLowerCase());
    if (bit === undefined) return null;
    mask |= bit;
  }
  return mask;
}

export function parseInstruction(rawLine, fmtId = 'rv64y') {
  const stripped = (rawLine || '').replace(/(?:\/\/|#|;).*$/, '').trim();
  if (!stripped) {
    return { ok: false, error: 'Enter an instruction (e.g. caddi ca0, ca0, 0x100).' };
  }
  const m = stripped.match(/^([a-zA-Z_][a-zA-Z0-9_.]*)\s*(.*)$/);
  if (!m) {
    return { ok: false, error: 'Invalid syntax. Try: caddi, scaddr, scbnds, scbndsr, acperm, scmode, sentry, clrtag.' };
  }
  const mnemonic = m[1].toLowerCase();
  const rest = m[2].trim();
  const op = MNEMONIC_MAP[mnemonic];
  if (!op) {
    return {
      ok: false,
      error: `Unknown instruction "${m[1]}". Supported: caddi, scaddr, scbnds, scbndsr, acperm, scmode, sentry, clrtag.`,
    };
  }

  if (op === 'SENTRY' || op === 'CLRTAG') {
    return { ok: true, op, params: {}, cmd: stripped };
  }

  const commaParts = rest.split(',').map(s => s.trim()).filter(Boolean);
  const valStr = commaParts.length > 0 ? commaParts[commaParts.length - 1] : '';
  if (!valStr) {
    return { ok: false, error: `Missing operand for ${m[1]}.` };
  }

  if (op === 'CADDI') {
    const imm = parseNumInput(valStr);
    if (imm === null) return { ok: false, error: `Invalid immediate "${valStr}".` };
    return { ok: true, op, params: { imm }, cmd: stripped };
  }
  if (op === 'SCADDR') {
    const addr = parseNumInput(valStr);
    if (addr === null) return { ok: false, error: `Invalid address "${valStr}".` };
    return { ok: true, op, params: { addr }, cmd: stripped };
  }
  if (op === 'SCBNDS' || op === 'SCBNDSR') {
    const length = parseNumInput(valStr);
    if (length === null || length < 0n) return { ok: false, error: `Invalid length "${valStr}".` };
    return { ok: true, op, params: { length }, cmd: stripped };
  }
  if (op === 'ACPERM') {
    const expr = commaParts.length > 1 ? valStr : rest;
    const mask = parsePermsMask(expr, fmtId);
    if (mask === null) return { ok: false, error: `Invalid permissions mask "${expr}". Use hex or names like R|W|C.` };
    return { ok: true, op, params: { mask }, cmd: stripped };
  }
  if (op === 'SCMODE') {
    const lc = valStr.toLowerCase();
    let mode = null;
    if (lc === '0' || lc === 'cap' || lc === 'restricted') mode = 0;
    else if (lc === '1' || lc === 'int' || lc === 'executive' || lc === 'exec') mode = 1;
    else {
      const n = parseNumInput(valStr);
      if (n !== null && (n === 0n || n === 1n)) mode = Number(n);
    }
    if (mode === null) return { ok: false, error: `Invalid mode "${valStr}". Use 0/1, cap/int, or restricted/executive.` };
    return { ok: true, op, params: { mode }, cmd: stripped };
  }

  return { ok: false, error: `Unsupported instruction "${m[1]}".` };
}

export function getQuickInstructions(fmtId) {
  if (fmtId === 'cc128m') {
    return [
      { label: 'caddi +0x100', cmd: 'caddi c0, c0, 0x100' },
      { label: 'scbnds 0x800', cmd: 'scbnds c0, c0, 0x800' },
      { label: 'scbndsr 0x12345', cmd: 'scbndsr c0, c0, 0x12345' },
      { label: 'acperm R|W|LC', cmd: 'candperm c0, c0, R|W|LC' },
      { label: 'scmode exec', cmd: 'scmode c0, executive' },
      { label: 'sentry', cmd: 'sentry c0' },
      { label: 'clrtag', cmd: 'clrtag c0' },
    ];
  }
  if (fmtId === 'cc128') {
    return [
      { label: 'cincoffset +0x100', cmd: 'cincoffset ca0, ca0, 0x100' },
      { label: 'csetbounds 0x800', cmd: 'csetbounds ca0, ca0, 0x800' },
      { label: 'scbndsr 0x12345', cmd: 'scbndsr ca0, ca0, 0x12345' },
      { label: 'candperm R|W|LC', cmd: 'candperm ca0, ca0, R|W|LC' },
      { label: 'scmode 0', cmd: 'scmode ca0, 0' },
      { label: 'csealentry', cmd: 'csealentry ca0' },
      { label: 'clrtag', cmd: 'clrtag ca0' },
    ];
  }
  return [
    { label: 'caddi +0x100', cmd: 'caddi ca0, ca0, 0x100' },
    { label: 'scbnds 0x800', cmd: 'scbnds ca0, ca0, 0x800' },
    { label: 'scbndsr 0x12345', cmd: 'scbndsr ca0, ca0, 0x12345' },
    { label: 'acperm R|W|C', cmd: 'acperm ca0, ca0, R|W|C' },
    { label: 'scmode 1', cmd: 'scmode ca0, 1' },
    { label: 'sentry', cmd: 'sentry ca0' },
    { label: 'clrtag', cmd: 'clrtag ca0' },
  ];
}
