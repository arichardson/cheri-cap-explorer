// Freestanding cheri-compressed-cap WASM loader and high-level capability API.

import {
  CC128_PERM_BITS,
  CC128M_PERM_BITS,
  FORMATS,
  OTYPES,
  RVY_PERM_BITS,
  decodeRv32yApM,
  morelloBoundsAddr,
} from './formats.js';

let wasmEx = null;
let wasmResultPtr = 0;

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
  wasmResultPtr = wasmEx.cheri_wasm_result_ptr();
  return wasmEx;
}

function readWasmResult() {
  const u64 = new BigUint64Array(wasmEx.memory.buffer, wasmResultPtr, 22);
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
  };
}

export function decodeCapability(fmtId, metaIn, addrIn, tagIn, { isMemXor = false, lvbits = 1 } = {}) {
  const fmt = FORMATS[fmtId];
  const metaMasked = metaIn & fmt.metaMask;
  const addr = addrIn & fmt.addrMask;
  const tag = Boolean(tagIn);
  const lv = lvbits ? 1 : 0;

  if (fmtId === 'rv64y') wasmEx.cc128r_wasm_decode(metaMasked, addr, tag ? 1 : 0, lv);
  else if (fmtId === 'rv32y') wasmEx.cc64r_wasm_decode(Number(metaMasked), Number(addr), tag ? 1 : 0, lv);
  else if (fmtId === 'cc128') wasmEx.cc128_wasm_decode(metaMasked, addr, tag ? 1 : 0, isMemXor ? 1 : 0);
  else wasmEx.cc128m_wasm_decode(metaMasked, addr, tag ? 1 : 0);

  const w = readWasmResult();
  const ef = w.IE ? 0 : 1;
  const halfEw = Math.floor(fmt.ew / 2);
  const alignBits = ef === 1 ? 0 : (fmtId === 'cc128m' && w.E === fmt.maxEncodableE ? 0 : (w.E + halfEw));
  const subMask = (1n << BigInt(fmt.mw - 2)) - 1n;
  const lCout = (w.T & subMask) < (w.B & subMask) ? 1 : 0;
  const bounds = {
    ef, l8: fmtId === 'rv32y' ? Number(w.reserved) : 0,
    E: w.E, B: w.B, T: w.T, A: w.A, R: w.R,
    cb: w.cb, ct: w.ct, lCout, lMsb: w.IE ? 1 : (fmtId === 'rv32y' ? Number(w.reserved) : 0),
    malformed: !w.boundsValid,
    nonCanonicalInfinite: w.nonCanonicalInfinite,
    boundsAddr: w.boundsAddr,
    base: w.base, top: w.top, length: w.length,
    offset: w.boundsAddr - w.base,
    inBounds: w.boundsValid && w.boundsAddr >= w.base && w.boundsAddr < w.top,
    isInfinite: w.boundsValid && w.base === 0n && w.top === fmt.maxTop,
    repMin: w.repMin, repMax: w.repMax, repSpan: w.repSpan,
    alignBits, granularity: 1n << BigInt(alignBits),
  };

  let meta;
  if (fmtId === 'rv64y') {
    const perms = {
      R: Boolean(w.hwperms & RVY_PERM_BITS.R), W: Boolean(w.hwperms & RVY_PERM_BITS.W),
      X: Boolean(w.hwperms & RVY_PERM_BITS.X), C: Boolean(w.hwperms & RVY_PERM_BITS.C),
      LM: Boolean(w.hwperms & RVY_PERM_BITS.LM), LG: Boolean(lv && (w.hwperms & RVY_PERM_BITS.LG)),
      SL: Boolean(lv && (w.hwperms & RVY_PERM_BITS.SL)), ASR: Boolean(w.hwperms & RVY_PERM_BITS.ASR),
    };
    meta = {
      ct: w.otype, sealed: w.sealed,
      otypeName: w.otype === OTYPES.rv64y.UNSEALED ? 'Unsealed' : 'Sentry (CT=1)',
      gl: w.level, ap: w.rawApField, hwperms: w.hwperms, perms, permsValid: w.permsValid,
      mode: w.flags,
      modeName: w.flags === 0 ? 'Cap Mode (0)' : 'Int Mode (1)',
      sdp: w.uperms, hasReservedSet: w.hasReserved,
    };
  } else if (fmtId === 'rv32y') {
    const apDecoded = decodeRv32yApM(w.rawApField, lv);
    const perms = {
      R: Boolean(w.hwperms & RVY_PERM_BITS.R), W: Boolean(w.hwperms & RVY_PERM_BITS.W),
      X: Boolean(w.hwperms & RVY_PERM_BITS.X), C: Boolean(w.hwperms & RVY_PERM_BITS.C),
      LM: Boolean(w.hwperms & RVY_PERM_BITS.LM), LG: Boolean(lv && (w.hwperms & RVY_PERM_BITS.LG)),
      SL: Boolean(lv && (w.hwperms & RVY_PERM_BITS.SL)), ASR: Boolean(w.hwperms & RVY_PERM_BITS.ASR),
    };
    meta = {
      ct: w.otype, sealed: w.sealed,
      otypeName: w.otype === OTYPES.rv32y.UNSEALED ? 'Unsealed' : 'Sentry (CT=1)',
      gl: w.level, apm: w.rawApField, apDecoded, hwperms: w.hwperms,
      perms, permsValid: w.permsValid,
      mode: apDecoded.mode,
      modeName: apDecoded.mode === null ? 'N/A (non-exec)' : (apDecoded.mode === 0 ? 'Cap Mode (0)' : 'Int Mode (1)'),
      sdp: w.uperms, hasReservedSet: w.hasReserved || apDecoded.reserved,
    };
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
    fmtId, tag, metaRaw: fmtId === 'cc128m' ? w.pesbtMem : w.pesbtRaw,
    metaMem: w.pesbtMem, addr: w.addr, bounds, meta, engine: 'wasm',
  };
}

export function computeBoundsEncoding(fmtId, reqBase, reqLen, lvbits = 1) {
  const fmt = FORMATS[fmtId];
  const halfEw = Math.floor(fmt.ew / 2);
  const rawBase = reqBase & fmt.addrMask;
  const base = fmtId === 'cc128m' ? morelloBoundsAddr(rawBase) : rawBase;
  const len = reqLen < 0n ? 0n : (reqLen > fmt.maxTop ? fmt.maxTop : reqLen);
  const lv = lvbits ? 1 : 0;
  const lenLo = len & ((1n << 64n) - 1n);
  const lenHi = Number(len >> 64n);

  if (fmtId === 'rv64y') wasmEx.cc128r_wasm_compute_bounds(rawBase, lenLo, lenHi, lv);
  else if (fmtId === 'rv32y') wasmEx.cc64r_wasm_compute_bounds(Number(rawBase), len, lv);
  else if (fmtId === 'cc128') wasmEx.cc128_wasm_compute_bounds(rawBase, lenLo, lenHi);
  else wasmEx.cc128m_wasm_compute_bounds(rawBase, lenLo, lenHi);

  const w = readWasmResult();
  const ef = w.IE ? 0 : 1;
  const alignBits = ef === 1 ? 0 : (fmtId === 'cc128m' && w.E === fmt.maxEncodableE ? 0 : (w.E + halfEw));
  const reqTop = base + len;
  return {
    ef, E: w.E, alignBits, granularity: 1n << BigInt(alignBits),
    cram: w.cram, crrl: w.crrl === 0n && len > 0n ? fmt.maxTop : w.crrl,
    roundedBase: w.base, roundedTop: w.top, roundedLen: w.length,
    padBefore: base >= w.base ? (base - w.base) : 0n,
    padAfter: w.top >= reqTop ? (w.top - reqTop) : 0n,
    exact: w.exact, boundsBits: w.ebtOut,
  };
}

export function isRepresentable(fmtId, metaRaw, curAddr, newAddr, lvbits = 1) {
  const lv = lvbits ? 1 : 0;
  if (fmtId === 'rv64y') return wasmEx.cc128r_wasm_is_representable(metaRaw, curAddr, newAddr, lv) !== 0;
  if (fmtId === 'rv32y') return wasmEx.cc64r_wasm_is_representable(Number(metaRaw), Number(curAddr), Number(newAddr), lv) !== 0;
  if (fmtId === 'cc128') return wasmEx.cc128_wasm_is_representable(metaRaw, curAddr, newAddr) !== 0;
  return wasmEx.cc128m_wasm_is_representable(metaRaw, curAddr, newAddr) !== 0;
}

export function setRvyPerms(fmtId, metaRaw, addr, tag, lvbits, reqPerms) {
  const lv = lvbits ? 1 : 0;
  if (fmtId === 'rv64y') {
    return wasmEx.cc128r_wasm_set_perms(metaRaw, addr, tag ? 1 : 0, lv, BigInt(reqPerms));
  }
  return BigInt(wasmEx.cc64r_wasm_set_perms(Number(metaRaw), Number(addr), tag ? 1 : 0, lv, Number(BigInt(reqPerms) & 0xffffffffn)));
}

export function replaceBoundsBits(fmtId, metaRaw, boundsBits) {
  const mask = FORMATS[fmtId].ebtMask;
  return (metaRaw & ~mask) | (boundsBits & mask);
}

export function makeInfiniteCap(fmtId, lvbits = 1) {
  const lv = lvbits ? 1 : 0;
  return decodeCapability(fmtId, FORMATS[fmtId].infiniteMeta[lv], 0n, true, { lvbits: lv });
}
