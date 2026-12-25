// Freestanding C++ cheri-compressed-cap WASM loader, embedded metadata hydration,
// and unified format-dispatched capability API.

export const FMT_IDS = Object.freeze({ rv64y: 0, rv32y: 1, cc128: 2, cc128m: 3 });

export const STATUS = Object.freeze({
  OK: 0,
  SEALED: 1,
  MALFORMED: 2,
  MORELLO_SIGN_CHANGE: 3,
  UNREPRESENTABLE: 4,
  MONOTONICITY: 5,
  INEXACT: 6,
  NO_EXEC: 7,
  ALREADY_SEALED: 8,
  MORELLO_TBI_BOUND: 9,
});

export let CC128_MEM_XOR_MASK = 0n;
export const FORMATS = {};
export const OTYPES = {};
export const RVY_PERM_BITS = {};
export const CC128_PERM_BITS = [];
export const CC128M_PERM_BITS = [];
export const RV32Y_AP_TABLE = {};

const RVY_PERM_KEYS = Object.freeze({
  PERM_WRITE: 'W',
  PERM_LOAD_MUTABLE: 'LM',
  PERM_ELEVATE_LEVEL: 'LG',
  PERM_STORE_LEVEL: 'SL',
  PERM_LEVEL: 'G',
  PERM_CAPABILITY: 'C',
  PERM_ACCESS_SYS_REGS: 'ASR',
  PERM_EXECUTE: 'X',
  PERM_READ: 'R',
});

const CC128_PERM_LABELS = Object.freeze({
  PERM_GLOBAL: ['G', 'Global'],
  PERM_EXECUTE: ['X', 'Execute'],
  PERM_LOAD: ['R', 'Load'],
  PERM_STORE: ['W', 'Store'],
  PERM_LOAD_CAP: ['LC', 'Load Cap'],
  PERM_STORE_CAP: ['SC', 'Store Cap'],
  PERM_STORE_LOCAL: ['SL', 'Store Local'],
  PERM_SEAL: ['Seal', 'Seal'],
  PERM_CINVOKE: ['CInv', 'CInvoke'],
  PERM_UNSEAL: ['Unseal', 'Unseal'],
  PERM_ACCESS_SYS_REGS: ['ASR', 'ASR'],
  PERM_SETCID: ['SetCID', 'SetCID'],
});

const CC128M_PERM_LABELS = Object.freeze({
  PERM_LOAD: ['R', 'Load (R)'],
  PERM_STORE: ['W', 'Store (W)'],
  PERM_EXECUTE: ['X', 'Execute (X)'],
  PERM_LOAD_CAP: ['LC', 'Load Cap'],
  PERM_STORE_CAP: ['SC', 'Store Cap'],
  PERM_STORE_LOCAL: ['SL', 'Store Local'],
  PERM_SEAL: ['Seal', 'Seal'],
  PERM_UNSEAL: ['Unseal', 'Unseal'],
  PERM_SYSTEM: ['Sys', 'System'],
  PERM_BRANCH_SEALED_PAIR: ['BSP', 'BSP'],
  PERM_SETCID: ['SetCID', 'SetCID'],
  PERM_MUTABLE_LOAD: ['ML', 'MutLoad'],
  PERM_EXECUTIVE: ['Exec', 'Executive'],
  PERM_GLOBAL: ['G', 'Global'],
});

let wasmEx = null;
let wasmResultPtr = 0;

function hydrateMetadata(ex) {
  const ptr = ex.cc_metadata_ptr();
  const len = ex.cc_metadata_len();
  const json = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ptr, len));
  const raw = JSON.parse(json);

  for (const [fmtId, f] of Object.entries(raw.formats)) {
    const bits = BigInt(f.xlen);
    const fields = { ...f.fields };
    if (fields.EXPONENT_FORMAT) fields.EF = fields.EXPONENT_FORMAT;
    if (fields.INTERNAL_EXPONENT || fields.EXPONENT_ZERO) {
      fields.IE = fields.INTERNAL_EXPONENT || fields.EXPONENT_ZERO;
    }
    if (fields.EXPONENT_HIGH_PART) fields.TE = fields.EXPONENT_HIGH_PART;
    if (fields.EXPONENT_LOW_PART) fields.BE = fields.EXPONENT_LOW_PART;

    FORMATS[fmtId] = Object.freeze({
      id: f.id,
      name: f.name,
      capBits: f.capBits,
      xlen: f.xlen,
      hexDigits: f.hexDigits,
      mw: f.mw,
      ew: f.ew,
      maxE: f.maxE,
      maxEncodableE: f.maxEncodableE,
      addrMask: (1n << bits) - 1n,
      maxTop: 1n << bits,
      metaMask: (1n << bits) - 1n,
      memXorMask: BigInt(f.memXorMask),
      cursorMask: BigInt(f.cursorMask),
      flagBits: f.flagBits,
      ebtMask: BigInt(f.ebtMask),
      nullMeta: BigInt(f.nullMeta),
      malformedMeta: BigInt(f.malformedMeta),
      infiniteMeta: Object.freeze({ 0: BigInt(f.infiniteMeta['0']), 1: BigInt(f.infiniteMeta['1']) }),
      permsAll: f.permsAll,
      upermsAll: f.upermsAll,
      upermsShft: f.upermsShft,
      permsMask: f.permsMask,
      fields: Object.freeze(fields),
    });

    const ot = {};
    for (const [k, v] of Object.entries(f.otypes)) {
      ot[k.startsWith('OTYPE_') ? k.slice(6) : k] = v;
    }
    OTYPES[fmtId] = Object.freeze(ot);
  }

  CC128_MEM_XOR_MASK = FORMATS.cc128.memXorMask;

  for (const p of raw.formats.rv64y.perms) {
    const key = RVY_PERM_KEYS[p.name];
    if (key) RVY_PERM_BITS[key] = p.mask;
  }

  CC128_PERM_BITS.length = 0;
  for (const p of [...raw.formats.cc128.perms].sort((a, b) => a.bit - b.bit)) {
    const label = CC128_PERM_LABELS[p.name];
    CC128_PERM_BITS.push({ key: label ? label[0] : p.name, name: label ? label[1] : p.name, bit: p.bit, mask: p.mask });
  }

  CC128M_PERM_BITS.length = 0;
  const mPerms = [...raw.formats.cc128m.perms].sort((a, b) => b.bit - a.bit);
  const mFmt = raw.formats.cc128m;
  const uCount = Math.round(Math.log2(mFmt.upermsAll + 1));
  const uEntries = [];
  for (let u = uCount - 1; u >= 0; u--) {
    const bit = mFmt.upermsShft + u;
    uEntries.push({ key: `U${u}`, name: `User[${u}]`, bit, mask: 1 << bit });
  }
  let insertedU = false;
  for (const p of mPerms) {
    if (!insertedU && p.bit < mFmt.upermsShft) {
      CC128M_PERM_BITS.push(...uEntries);
      insertedU = true;
    }
    const label = CC128M_PERM_LABELS[p.name];
    CC128M_PERM_BITS.push({ key: label ? label[0] : p.name, name: label ? label[1] : p.name, bit: p.bit, mask: p.mask });
  }
  if (!insertedU) CC128M_PERM_BITS.push(...uEntries);

  RV32Y_AP_TABLE[0] = Object.freeze(raw.rv32yApTable['0']);
  RV32Y_AP_TABLE[1] = Object.freeze(raw.rv32yApTable['1']);
}

export async function initWasm(wasmUrl = new URL('../wasm/cheri_cap.wasm', import.meta.url)) {
  if (wasmEx) return wasmEx;
  let instance;
  if (typeof process !== 'undefined' && process.versions?.node) {
    const { readFile } = await import('node:fs/promises');
    const bytes = await readFile(wasmUrl);
    ({ instance } = await WebAssembly.instantiate(bytes));
  } else {
    const url = new URL(wasmUrl, import.meta.url);
    if (!url.search) url.search = new URL(import.meta.url).search;
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`Failed to fetch ${url} (HTTP ${resp.status})`);
    if (WebAssembly.instantiateStreaming) {
      try {
        ({ instance } = await WebAssembly.instantiateStreaming(resp.clone()));
      } catch {
        const bytes = await resp.arrayBuffer();
        ({ instance } = await WebAssembly.instantiate(bytes));
      }
    } else {
      const bytes = await resp.arrayBuffer();
      ({ instance } = await WebAssembly.instantiate(bytes));
    }
  }
  wasmEx = instance.exports;
  wasmResultPtr = wasmEx.cc_result_ptr();
  hydrateMetadata(wasmEx);
  return wasmEx;
}

function fmtNum(fmtId) {
  return FMT_IDS[fmtId] ?? 0;
}

function readWasmResult() {
  const u64 = new BigUint64Array(wasmEx.memory.buffer, wasmResultPtr, 23);
  const meta = u64[15], bt = u64[16], corr = u64[17], perms = u64[18];
  const s8 = (v) => (v > 127 ? v - 256 : v);
  return {
    base: u64[0],
    top: (u64[2] << 64n) | u64[1],
    length: (u64[4] << 64n) | u64[3],
    addr: u64[5],
    pesbtRaw: u64[6],
    pesbtMem: u64[7],
    repMin: u64[8],
    repMax: (u64[10] << 64n) | u64[9],
    repSpan: (u64[12] << 64n) | u64[11],
    cram: u64[13],
    crrl: u64[14],
    E: Number(meta & 0xffn),
    IE: Boolean((meta >> 8n) & 1n),
    boundsValid: Boolean((meta >> 9n) & 1n),
    tag: Boolean((meta >> 10n) & 1n),
    sealed: Boolean((meta >> 11n) & 1n),
    exact: Boolean((meta >> 12n) & 1n),
    nonCanonicalInfinite: Boolean((meta >> 13n) & 1n),
    level: Number((meta >> 14n) & 1n),
    hasReserved: Boolean((meta >> 15n) & 1n),
    permsValid: Boolean((meta >> 16n) & 1n),
    alignBits: Number((meta >> 17n) & 0x7fn),
    lCout: Number((meta >> 24n) & 1n),
    lMsb: Number((meta >> 25n) & 1n),
    B: BigInt(Number(bt & 0xffffn)),
    T: BigInt(Number((bt >> 16n) & 0xffffn)),
    A: BigInt(Number((bt >> 32n) & 0xffffn)),
    R: BigInt(Number((bt >> 48n) & 0xffffn)),
    cb: s8(Number(corr & 0xffn)),
    ct: s8(Number((corr >> 8n) & 0xffn)),
    flags: Number((corr >> 16n) & 0xffn),
    reserved: BigInt(Number((corr >> 24n) & 0xffn)),
    otype: Number((corr >> 32n) & 0xffffffffn),
    hwperms: Number(perms & 0xffffffffn),
    uperms: Number((perms >> 32n) & 0xffffffffn),
    boundsAddr: u64[19],
    ebtOut: u64[20],
    rawApField: Number(u64[21]),
    status: Number(u64[22]),
  };
}

export function decodeRv32yApM(apm5, lvbits = 1) {
  const lv = lvbits ? 1 : 0;
  const table = RV32Y_AP_TABLE[lv];
  const entry = table[Number(BigInt(apm5) & BigInt(table.length - 1))];
  if (!entry.valid) {
    return { ...entry, reserved: true, label: `Reserved (Q${entry.quadrant}.${entry.field}${lv ? '' : ', lvbits=0'})` };
  }
  const keys = lv ? ['R', 'W', 'X', 'C', 'LM', 'LG', 'SL', 'ASR'] : ['R', 'W', 'X', 'C', 'LM', 'ASR'];
  const active = keys.filter((k) => Boolean(entry.perms & RVY_PERM_BITS[k]));
  const permStr = active.length ? active.join('+') : 'NONE';
  const modeStr = entry.mode === null ? '' : (entry.mode === 0 ? ' (Cap)' : ' (Int)');
  return { ...entry, reserved: false, label: `${permStr}${modeStr}` };
}

export function permMask(fmtId, keys, lvbits = 1) {
  const lv = lvbits ? 1 : 0;
  if (fmtId === 'rv64y' || fmtId === 'rv32y') {
    let mask = 0;
    for (const k of keys) {
      if (!lv && (k === 'LG' || k === 'SL' || k === 'G')) continue;
      mask |= RVY_PERM_BITS[k] || 0;
    }
    return mask;
  }
  const list = fmtId === 'cc128m' ? CC128M_PERM_BITS : CC128_PERM_BITS;
  let mask = 0;
  for (const p of list) {
    if (keys.includes(p.key)) mask |= p.mask;
  }
  return mask;
}

function buildCapObject(fmtId, lv) {
  const fmt = FORMATS[fmtId];
  const w = readWasmResult();
  const bounds = {
    ef: w.IE ? 0 : 1,
    l8: fmtId === 'rv32y' ? Number(w.reserved) : 0,
    E: w.E, B: w.B, T: w.T, A: w.A, R: w.R,
    cb: w.cb, ct: w.ct, lCout: w.lCout, lMsb: w.lMsb,
    malformed: !w.boundsValid,
    nonCanonicalInfinite: w.nonCanonicalInfinite,
    boundsAddr: w.boundsAddr,
    base: w.base, top: w.top, length: w.length,
    offset: w.boundsAddr - w.base,
    inBounds: w.boundsValid && w.boundsAddr >= w.base && w.boundsAddr < w.top,
    isInfinite: w.boundsValid && w.base === 0n && w.top === fmt.maxTop,
    repMin: w.repMin, repMax: w.repMax, repSpan: w.repSpan,
    alignBits: w.alignBits, granularity: 1n << BigInt(w.alignBits),
  };

  let meta;
  if (fmtId === 'rv64y' || fmtId === 'rv32y') {
    const is64 = fmtId === 'rv64y';
    const perms = {
      R: Boolean(w.hwperms & RVY_PERM_BITS.R), W: Boolean(w.hwperms & RVY_PERM_BITS.W),
      X: Boolean(w.hwperms & RVY_PERM_BITS.X), C: Boolean(w.hwperms & RVY_PERM_BITS.C),
      LM: Boolean(w.hwperms & RVY_PERM_BITS.LM), LG: Boolean(lv && (w.hwperms & RVY_PERM_BITS.LG)),
      SL: Boolean(lv && (w.hwperms & RVY_PERM_BITS.SL)), ASR: Boolean(w.hwperms & RVY_PERM_BITS.ASR),
    };
    const ot = OTYPES[fmtId];
    const baseMeta = {
      ct: w.otype, sealed: w.sealed,
      otypeName: w.otype === ot.UNSEALED ? 'Unsealed' : 'Sentry (CT=1)',
      gl: w.level, hwperms: w.hwperms, perms, permsValid: w.permsValid, sdp: w.uperms,
    };
    if (is64) {
      meta = {
        ...baseMeta, ap: w.rawApField, mode: w.flags,
        modeName: w.flags === 0 ? 'Cap Mode (0)' : 'Int Mode (1)',
        hasReservedSet: w.hasReserved,
      };
    } else {
      const apDecoded = decodeRv32yApM(w.rawApField, lv);
      meta = {
        ...baseMeta, apm: w.rawApField, apDecoded, mode: apDecoded.mode,
        modeName: apDecoded.mode === null ? 'N/A (non-exec)' : (apDecoded.mode === 0 ? 'Cap Mode (0)' : 'Int Mode (1)'),
        hasReservedSet: w.hasReserved || apDecoded.reserved,
      };
    }
  } else if (fmtId === 'cc128m') {
    const ot = OTYPES.cc128m;
    const perms = {};
    for (const p of CC128M_PERM_BITS) perms[p.key] = Boolean(w.hwperms & p.mask);
    let otypeName = `Sealed (0x${w.otype.toString(16)})`;
    if (w.otype === ot.UNSEALED) otypeName = 'Unsealed (0)';
    else if (w.otype === ot.SENTRY) otypeName = 'RB / Sentry (1)';
    else if (w.otype === ot.LOAD_PAIR_BRANCH) otypeName = 'LPB (2)';
    else if (w.otype === ot.LOAD_BRANCH) otypeName = 'LB (3)';
    meta = {
      otype: w.otype, sealed: w.sealed, otypeName, flags: w.flags,
      mode: perms.Exec ? 1 : 0, modeName: perms.Exec ? 'Executive (1)' : 'Restricted (0)',
      permsMask: w.hwperms, perms, permsValid: true, hasReservedSet: false,
    };
  } else {
    const ot = OTYPES.cc128;
    const perms = {};
    for (const p of CC128_PERM_BITS) perms[p.key] = Boolean(w.hwperms & p.mask);
    let otypeName = `Sealed (0x${w.otype.toString(16)})`;
    if (w.otype === ot.UNSEALED) otypeName = 'Unsealed (-1)';
    else if (w.otype === ot.SENTRY) otypeName = 'Sentry (-2)';
    else if (w.otype === ot.INDIRECT_PAIR) otypeName = 'Indirect Pair (-3)';
    else if (w.otype === ot.INDIRECT_SENTRY) otypeName = 'Indirect Sentry (-4)';
    else if (w.otype >= ot.MIN_RESERVED) otypeName = `Reserved (-${(ot.MAX_REPRESENTABLE + 1) - w.otype})`;
    meta = {
      otype: w.otype, sealed: w.sealed, otypeName, flags: w.flags,
      mode: w.flags, modeName: w.flags ? 'Cap Mode (Flags=1)' : 'Int Mode (Flags=0)',
      hwperms: w.hwperms, uperms: w.uperms, perms, permsValid: true,
      reserved: w.reserved, hasReservedSet: w.hasReserved,
    };
  }

  return {
    cap: {
      fmtId,
      tag: w.tag,
      metaRaw: fmtId === 'cc128m' ? w.pesbtMem : w.pesbtRaw,
      metaMem: w.pesbtMem,
      addr: w.addr,
      bounds,
      meta,
      engine: 'wasm',
    },
    exact: w.exact,
    status: w.status,
  };
}

export function decodeCapability(fmtId, metaIn, addrIn, tagIn, { isMemXor = false, lvbits = 1 } = {}) {
  const fmt = FORMATS[fmtId];
  const lv = lvbits ? 1 : 0;
  wasmEx.cc_decode(fmtNum(fmtId), metaIn & fmt.metaMask, addrIn & fmt.addrMask, tagIn ? 1 : 0, lv, isMemXor ? 1 : 0);
  return buildCapObject(fmtId, lv).cap;
}

export function computeBoundsEncoding(fmtId, reqBase, reqLen, lvbits = 1) {
  const fmt = FORMATS[fmtId];
  const rawBase = reqBase & fmt.addrMask;
  const baddr = boundsAddr(fmtId, rawBase);
  const len = reqLen < 0n ? 0n : (reqLen > fmt.maxTop ? fmt.maxTop : reqLen);
  const lenLo = len & ((1n << 64n) - 1n);
  const lenHi = Number(len >> 64n);
  wasmEx.cc_compute_bounds(fmtNum(fmtId), rawBase, lenLo, lenHi, lvbits ? 1 : 0);
  const w = readWasmResult();
  const reqTop = baddr + len;
  return {
    ef: w.IE ? 0 : 1,
    E: w.E,
    alignBits: w.alignBits,
    granularity: 1n << BigInt(w.alignBits),
    cram: w.cram,
    crrl: w.crrl === 0n && len > 0n ? fmt.maxTop : w.crrl,
    roundedBase: w.base,
    roundedTop: w.top,
    roundedLen: w.length,
    padBefore: baddr >= w.base ? (baddr - w.base) : 0n,
    padAfter: w.top >= reqTop ? (w.top - reqTop) : 0n,
    exact: w.exact,
    boundsBits: w.ebtOut,
  };
}

export function isRepresentable(fmtId, metaRaw, curAddr, newAddr, lvbits = 1, precise = true) {
  return wasmEx.cc_is_representable(fmtNum(fmtId), metaRaw, curAddr, newAddr, lvbits ? 1 : 0, precise ? 1 : 0) !== 0;
}

export function boundsAddr(fmtId, addr) {
  const fmt = FORMATS[fmtId];
  return wasmEx.cc_bounds_addr(fmtNum(fmtId), addr & fmt.addrMask);
}

export function legalizePerms(fmtId, metaRaw, addr, tag, lvbits, reqPerms) {
  return Number(wasmEx.cc_legalize_perms(fmtNum(fmtId), metaRaw, addr, tag ? 1 : 0, lvbits ? 1 : 0, BigInt(reqPerms)));
}

export function setPerms(fmtId, metaRaw, addr, tag, lvbits, reqPerms, preserveSw = true) {
  const lv = lvbits ? 1 : 0;
  wasmEx.cc_set_perms(fmtNum(fmtId), metaRaw, addr, tag ? 1 : 0, lv, BigInt(reqPerms), preserveSw ? 1 : 0);
  return buildCapObject(fmtId, lv);
}

export function andPerms(fmtId, metaRaw, addr, tag, lvbits, permMask) {
  const lv = lvbits ? 1 : 0;
  wasmEx.cc_and_perms(fmtNum(fmtId), metaRaw, addr, tag ? 1 : 0, lv, BigInt(permMask));
  return buildCapObject(fmtId, lv);
}

export function togglePerm(fmtId, metaRaw, addr, tag, lvbits, permBit, enable) {
  const lv = lvbits ? 1 : 0;
  wasmEx.cc_toggle_perm(fmtNum(fmtId), metaRaw, addr, tag ? 1 : 0, lv, BigInt(permBit), enable ? 1 : 0);
  return buildCapObject(fmtId, lv);
}

export function setSwPerms(fmtId, metaRaw, addr, tag, lvbits, swPerms) {
  const lv = lvbits ? 1 : 0;
  wasmEx.cc_set_sw_perms(fmtNum(fmtId), metaRaw, addr, tag ? 1 : 0, lv, Number(swPerms));
  return buildCapObject(fmtId, lv);
}

export function setLevel(fmtId, metaRaw, addr, tag, lvbits, level) {
  const lv = lvbits ? 1 : 0;
  wasmEx.cc_set_level(fmtNum(fmtId), metaRaw, addr, tag ? 1 : 0, lv, level ? 1 : 0);
  return buildCapObject(fmtId, lv);
}

export function setAddr(fmtId, metaRaw, addr, tag, lvbits, newAddr) {
  const lv = lvbits ? 1 : 0;
  wasmEx.cc_set_addr(fmtNum(fmtId), metaRaw, addr, tag ? 1 : 0, lv, newAddr);
  return buildCapObject(fmtId, lv);
}

export function setBounds(fmtId, metaRaw, addr, tag, lvbits, reqLen, exactOnly = true) {
  const fmt = FORMATS[fmtId];
  const lv = lvbits ? 1 : 0;
  const len = reqLen < 0n ? 0n : (reqLen > fmt.maxTop ? fmt.maxTop : reqLen);
  const lenLo = len & ((1n << 64n) - 1n);
  const lenHi = Number(len >> 64n);
  wasmEx.cc_set_bounds(fmtNum(fmtId), metaRaw, addr, tag ? 1 : 0, lv, lenLo, lenHi, exactOnly ? 1 : 0);
  return buildCapObject(fmtId, lv);
}

export function setMode(fmtId, metaRaw, addr, tag, lvbits, mode) {
  const lv = lvbits ? 1 : 0;
  wasmEx.cc_set_mode(fmtNum(fmtId), metaRaw, addr, tag ? 1 : 0, lv, mode ? 1 : 0);
  return buildCapObject(fmtId, lv);
}

export function setOtype(fmtId, metaRaw, addr, tag, lvbits, otype, checkSealed = false) {
  const lv = lvbits ? 1 : 0;
  wasmEx.cc_set_otype(fmtNum(fmtId), metaRaw, addr, tag ? 1 : 0, lv, Number(otype), checkSealed ? 1 : 0);
  return buildCapObject(fmtId, lv);
}

export function replaceBoundsBits(fmtId, metaRaw, boundsBits) {
  const mask = FORMATS[fmtId].ebtMask;
  return (metaRaw & ~mask) | (boundsBits & mask);
}

export function makeInfiniteCap(fmtId, lvbits = 1) {
  const lv = lvbits ? 1 : 0;
  return decodeCapability(fmtId, FORMATS[fmtId].infiniteMeta[lv], 0n, true, { lvbits: lv });
}
