// Capability presets and instruction effect simulation.

import { fmtHex, getBits, setBits } from './format.js';
import { FORMATS, OTYPES, RVY_PERM_BITS, decodeRv32yApM } from './formats.js';
import {
  computeBoundsEncoding,
  decodeCapability,
  isRepresentable,
  makeInfiniteCap,
  replaceBoundsBits,
  setRvyPerms,
} from './wasm.js';

function setField(meta, field, value) {
  return setBits(meta, field.hi, field.lo, value);
}

export function buildPreset(fmtId, name, lvbits = 1) {
  const fmt = FORMATS[fmtId];
  const f = fmt.fields;
  const inf = makeInfiniteCap(fmtId, lvbits);
  const rv64ApMask = lvbits ? 0xffn : 0x3fn;

  if (name === 'infinite') {
    return { metaRaw: inf.metaRaw, addr: 0n, tag: true };
  }
  if (name === 'null') {
    return { metaRaw: fmt.nullMeta, addr: 0n, tag: false };
  }
  if (name === 'stack') {
    const base = fmtId === 'rv32y' ? 0x7fffe000n : 0x0000003fffffe000n;
    const enc = computeBoundsEncoding(fmtId, base, 0x1000n, lvbits);
    let m = replaceBoundsBits(fmtId, inf.metaRaw, enc.boundsBits);
    if (fmtId === 'rv64y') m = setField(m, f.AP, 0b11100111n & rv64ApMask);
    else if (fmtId === 'rv32y') m = setField(m, f.AP_M, lvbits ? 0x1en : 0x1fn);
    else if (fmtId === 'cc128m') m = setField(m, f.ALL_PERMS, 0x37041n);
    else m = setField(m, f.HWPERMS, 0x7dn);
    return { metaRaw: m, addr: base + 0xf80n, tag: true };
  }
  if (name === 'unaligned') {
    const base = fmtId === 'rv32y' ? 0x10000003n : 0x0000000010000003n;
    const len = fmtId === 'rv32y' ? 0x5555n : 0x12345n;
    const enc = computeBoundsEncoding(fmtId, base, len, lvbits);
    let m = replaceBoundsBits(fmtId, inf.metaRaw, enc.boundsBits);
    if (fmtId === 'rv64y') m = setField(m, f.AP, 0b00100111n & rv64ApMask);
    else if (fmtId === 'rv32y') m = setField(m, f.AP_M, lvbits ? 0x17n : 0x1fn);
    else if (fmtId === 'cc128m') m = setField(m, f.ALL_PERMS, 0x36041n);
    const addr = fmtId === 'cc128m' ? (0x4200000000000000n | base) : base;
    return { metaRaw: m, addr, tag: true };
  }
  if (name === 'oob') {
    const base = fmtId === 'rv32y' ? 0x20000000n : 0x0000000080000000n;
    const len = 0x10000n;
    const enc = computeBoundsEncoding(fmtId, base, len, lvbits);
    return { metaRaw: replaceBoundsBits(fmtId, inf.metaRaw, enc.boundsBits), addr: base + len + 0x2400n, tag: true };
  }
  if (name === 'sentry') {
    const base = fmtId === 'rv32y' ? 0x80000000n : 0x0000000080001000n;
    const enc = computeBoundsEncoding(fmtId, base, 0x4000n, lvbits);
    let m = replaceBoundsBits(fmtId, inf.metaRaw, enc.boundsBits);
    if (fmtId === 'rv64y') {
      m = setField(m, f.AP, 0b01101101n & rv64ApMask);
      m = setField(m, f.OTYPE, OTYPES.rv64y.SENTRY);
    } else if (fmtId === 'rv32y') {
      m = setField(m, f.AP_M, 0x0an);
      m = setField(m, f.OTYPE, OTYPES.rv32y.SENTRY);
    } else if (fmtId === 'cc128m') {
      m = setField(m, f.ALL_PERMS, 0x2c043n);
      m = setField(m, f.OTYPE, OTYPES.cc128m.SENTRY);
    } else {
      m = setField(m, f.OTYPE, OTYPES.cc128.SENTRY);
      m = setField(m, f.HWPERMS, 0x17n);
    }
    return { metaRaw: m, addr: base + 0x40n, tag: true };
  }
  // malformed
  let metaRaw;
  if (fmtId === 'rv64y' || fmtId === 'rv32y') {
    metaRaw = 0x10n;
  } else if (fmtId === 'cc128m') {
    const enc55 = 55n ^ 0x3fn;
    metaRaw = setField(setField(0n, f.TE, enc55 >> 3n), f.BE, enc55 & 7n);
  } else {
    metaRaw = setField(setField(setField(0n, f.IE, 1n), f.TE, 6n), f.BE, 4n) | 0x20n;
  }
  return { metaRaw, addr: 0x1000n, tag: false };
}

export function simulateInstruction(cap, op, params = {}, lvbits = 1) {
  const fmt = FORMATS[cap.fmtId];
  const f = fmt.fields;
  let metaRaw = cap.metaRaw;
  let addr = cap.addr;
  let tag = cap.tag;
  const notes = [];
  let detaggedReason = null;
  const clearTag = (reason) => {
    if (tag) { tag = false; detaggedReason = reason; }
    notes.push(reason);
  };

  if (op === 'SCADDR' || op === 'CADDI') {
    const newAddr = op === 'CADDI'
      ? (addr + BigInt(params.imm || 0n)) & fmt.addrMask
      : (BigInt(params.addr || 0n) & fmt.addrMask);
    if (cap.meta.sealed) clearTag('Source capability is sealed');
    else if (cap.bounds.malformed) clearTag('Source capability has malformed bounds');
    else if (!isRepresentable(cap.fmtId, metaRaw, addr, newAddr, lvbits)) {
      if (cap.fmtId === 'cc128m' && cap.bounds.E < 48 && (((addr ^ newAddr) & (1n << 55n)) !== 0n)) {
        clearTag('Morello bit-55 sign change makes address unrepresentable');
      } else {
        clearTag(`Address ${fmtHex(newAddr, fmt.hexDigits)} is outside representable range [${fmtHex(cap.bounds.repMin, fmt.hexDigits)}, ${fmtHex(cap.bounds.repMax, fmt.hexDigits)})`);
      }
    } else {
      notes.push(`Address updated to ${fmtHex(newAddr, fmt.hexDigits)} (representable)`);
    }
    addr = newAddr;
  } else if (op === 'SCBNDS' || op === 'SCBNDSR') {
    const reqLen = BigInt(params.length || 0n);
    const enc = computeBoundsEncoding(cap.fmtId, addr, reqLen, lvbits);
    if (cap.meta.sealed) clearTag('Source capability is sealed');
    else if (cap.bounds.malformed) clearTag('Source capability has malformed bounds');
    else if (enc.roundedBase < cap.bounds.base || enc.roundedTop > cap.bounds.top) {
      clearTag(`Monotonicity violation: [${fmtHex(enc.roundedBase, fmt.hexDigits)}, ${fmtHex(enc.roundedTop, fmt.hexDigits)}) exceeds parent bounds`);
    } else if (op === 'SCBNDS' && !enc.exact) {
      clearTag(`Inexact bounds (align 2^${enc.alignBits}): SCBNDS cleared tag. Use SCBNDSR for rounded bounds.`);
    } else {
      notes.push(enc.exact
        ? `Exact bounds [${fmtHex(enc.roundedBase, fmt.hexDigits)}, ${fmtHex(enc.roundedTop, fmt.hexDigits)}) (E=${enc.E})`
        : `Rounded bounds [${fmtHex(enc.roundedBase, fmt.hexDigits)}, ${fmtHex(enc.roundedTop, fmt.hexDigits)}) (+${enc.padBefore}B / +${enc.padAfter}B, E=${enc.E})`);
    }
    metaRaw = replaceBoundsBits(cap.fmtId, metaRaw, enc.boundsBits);
  } else if (op === 'ACPERM') {
    const mask = BigInt(params.mask ?? 0n);
    if (cap.meta.sealed) clearTag('Source capability is sealed');
    if (cap.fmtId === 'rv64y') {
      const lv = lvbits ? 1 : 0;
      const curPerms = BigInt(cap.meta.hwperms) | (lv && cap.meta.gl ? BigInt(RVY_PERM_BITS.G) : 0n);
      metaRaw = setRvyPerms('rv64y', metaRaw, addr, tag, lv, curPerms & mask);
      notes.push(`ACPERM masked & legalized (mask=${fmtHex(mask, 0)})`);
    } else if (cap.fmtId === 'rv32y') {
      const lv = lvbits ? 1 : 0;
      const curPerms = cap.meta.hwperms | (lv && cap.meta.gl ? RVY_PERM_BITS.G : 0);
      metaRaw = setRvyPerms('rv32y', metaRaw, addr, tag, lv, curPerms & Number(mask & 0xffffffffn));
      const newApm = Number(getBits(metaRaw, f.AP_M.hi, f.AP_M.lo));
      notes.push(`RV32Y AP,M -> 0x${newApm.toString(16).padStart(2, '0')} (${decodeRv32yApM(newApm, lv).label})`);
    } else if (cap.fmtId === 'cc128m') {
      const newP = cap.meta.permsMask & Number(mask & 0x3ffffn);
      metaRaw = setField(metaRaw, f.ALL_PERMS, newP);
      notes.push(`Morello PERMS masked to 0x${newP.toString(16).padStart(5, '0')}`);
    } else {
      const newHw = cap.meta.hwperms & Number(mask & 0xfffn);
      metaRaw = setField(metaRaw, f.HWPERMS, newHw);
      notes.push(`HWPERMS masked to 0x${newHw.toString(16).padStart(3, '0')}`);
    }
  } else if (op === 'SCMODE') {
    const newMode = Number(params.mode || 0) ? 1 : 0;
    if (cap.meta.sealed) clearTag('Source capability is sealed');
    if (cap.fmtId === 'rv64y' || cap.fmtId === 'rv32y') {
      if (cap.meta.perms.X) {
        metaRaw = setField(metaRaw, f.MODE, newMode);
        notes.push(`Mode -> ${newMode === 0 ? 'Cap (0)' : 'Int (1)'}`);
      } else {
        notes.push('No-op: X perm absent, P remains 0');
      }
    } else if (cap.fmtId === 'cc128m') {
      const execBit = f.ALL_PERMS.lo + 1;
      metaRaw = setBits(metaRaw, execBit, execBit, newMode);
      notes.push(`Morello Executive -> ${newMode}`);
    } else {
      metaRaw = setField(metaRaw, f.FLAGS, newMode);
      notes.push(`FLAGS -> ${newMode}`);
    }
  } else if (op === 'SENTRY') {
    if (cap.meta.sealed) clearTag('Already sealed');
    else {
      metaRaw = setField(metaRaw, f.OTYPE, OTYPES[cap.fmtId].SENTRY);
      notes.push(`Sealed as Sentry (OTYPE=0x${OTYPES[cap.fmtId].SENTRY.toString(16)})`);
    }
  }

  const next = decodeCapability(cap.fmtId, metaRaw, addr, tag, { lvbits });
  return { next, notes, detaggedReason, metaXorDiff: cap.metaRaw ^ next.metaRaw, addrXorDiff: cap.addr ^ next.addr };
}
