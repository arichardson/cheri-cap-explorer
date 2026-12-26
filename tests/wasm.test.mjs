import assert from 'node:assert/strict';
import {
  decodeStateHash,
  encodeStateHash,
  formatCapText,
  parseCapHexInput,
  parseNumInput,
} from '../src/format.js';
import { buildPreset, parseInstruction, simulateInstruction } from '../src/sim.js';
import {
  CC128_MEM_XOR_MASK,
  CC128_PERM_BITS,
  CC128M_PERM_BITS,
  FORMATS,
  OTYPES,
  RV32Y_AP_TABLE,
  RVY_PERM_BITS,
  andPerms,
  boundsAddr,
  computeBoundsEncoding,
  decodeCapability,
  decodeRv32yApM,
  initWasm,
  isRepresentable,
  legalizePerms,
  makeInfiniteCap,
  permMask,
  setAddr,
  setBounds,
  setLevel,
  setMode,
  setOtype,
  setPerms,
  setSwPerms,
  togglePerm,
} from '../src/wasm.js';

await initWasm();

// 0. Embedded metadata hydrated from WASM binary
{
  for (const fmtId of ['rv64y', 'rv32y', 'cc128', 'cc128m']) {
    assert.ok(FORMATS[fmtId], `FORMATS.${fmtId} hydrated`);
    assert.ok(FORMATS[fmtId].metaMask > 0n);
    assert.ok(FORMATS[fmtId].addrMask > 0n);
    assert.ok(FORMATS[fmtId].cursorMask > 0n);
    assert.ok(FORMATS[fmtId].ebtMask > 0n);
    assert.equal(typeof FORMATS[fmtId].flagBits, 'number');
    assert.ok(FORMATS[fmtId].malformedMeta > 0n);
    const mal = buildPreset(fmtId, 'malformed', 1);
    const decMal = decodeCapability(fmtId, mal.metaRaw, mal.addr, mal.tag, { lvbits: 1 });
    if (fmtId !== 'cc128') {
      assert.equal(decMal.bounds.malformed, true, `${fmtId} malformedMeta must decode as malformed`);
    } else {
      // CC128 (ISAv9) does not set cr_bounds_valid=false in compute_base_top, so verify E=maxE and non-zero B.
      assert.equal(decMal.bounds.E, FORMATS.cc128.maxE);
      assert.ok(decMal.bounds.B > 0n);
    }
    assert.ok(Object.keys(FORMATS[fmtId].fields).length >= 10);
    assert.ok(OTYPES[fmtId] && OTYPES[fmtId].UNSEALED !== undefined && OTYPES[fmtId].SENTRY !== undefined);
  }
  assert.equal(FORMATS.cc128m.flagBits, 8);
  assert.equal(FORMATS.cc128m.cursorMask, 0x00ffffffffffffffn);
  assert.equal(FORMATS.rv64y.flagBits, 0);
  assert.equal(FORMATS.rv64y.cursorMask, FORMATS.rv64y.addrMask);
  assert.ok(RVY_PERM_BITS.R > 0 && RVY_PERM_BITS.LG > 0 && RVY_PERM_BITS.G > 0);
  assert.ok(CC128_PERM_BITS.length >= 10);
  assert.ok(CC128M_PERM_BITS.length >= 14);
  assert.equal(RV32Y_AP_TABLE[0].length, 32);
  assert.equal(RV32Y_AP_TABLE[1].length, 32);
  assert.equal(decodeRv32yApM(0, 1).reserved, false);
  assert.equal(permMask('rv64y', ['R', 'LG'], 0), RVY_PERM_BITS.R);
  assert.equal(permMask('rv64y', ['R', 'LG'], 1), RVY_PERM_BITS.R | RVY_PERM_BITS.LG);
  assert.ok(CC128_MEM_XOR_MASK > 0n);
}

// 0b. togglePerm across all 4 formats (including minimal legal supersets on RV64Y & RV32Y)
{
  for (const fmtId of ['rv64y', 'rv32y']) {
    const empty = setPerms(fmtId, makeInfiniteCap(fmtId, 1).metaRaw, 0n, true, 1, 0, true).cap;
    const withLg = togglePerm(fmtId, empty.metaRaw, 0n, true, 1, RVY_PERM_BITS.LG, true).cap;
    assert.equal(withLg.meta.perms.LG, true, `${fmtId} togglePerm(LG) must enable LG`);
    assert.equal(withLg.meta.perms.C, true, `${fmtId} togglePerm(LG) must enable prerequisite C`);
    assert.equal(withLg.meta.perms.R, true, `${fmtId} togglePerm(LG) must enable prerequisite R`);
    if (fmtId === 'rv32y') {
      assert.equal(withLg.meta.perms.LM, true, 'rv32y togglePerm(LG) must enable prerequisite LM');
    }

    const withSl = togglePerm(fmtId, empty.metaRaw, 0n, true, 1, RVY_PERM_BITS.SL, true).cap;
    assert.equal(withSl.meta.perms.SL, true, `${fmtId} togglePerm(SL) must enable SL`);
    assert.equal(withSl.meta.perms.C, true, `${fmtId} togglePerm(SL) must enable prerequisite C`);
    assert.equal(withSl.meta.perms.W, true, `${fmtId} togglePerm(SL) must enable prerequisite W`);
    if (fmtId === 'rv32y') {
      assert.equal(withSl.meta.perms.R, true, 'rv32y togglePerm(SL) must enable prerequisite R');
      assert.equal(withSl.meta.perms.LM, true, 'rv32y togglePerm(SL) must enable prerequisite LM');
    }

    const dropC = togglePerm(fmtId, withLg.metaRaw, 0n, true, 1, RVY_PERM_BITS.C, false).cap;
    assert.equal(dropC.meta.perms.C, false, `${fmtId} togglePerm(C, false) clears C`);
    assert.equal(dropC.meta.perms.LG, false, `${fmtId} togglePerm(C, false) drops dependent LG`);
  }

  const cc128Inf = makeInfiniteCap('cc128', 1);
  const cc128Off = togglePerm('cc128', cc128Inf.metaRaw, 0n, true, 1, CC128_PERM_BITS.find(p => p.key === 'X').mask, false).cap;
  assert.equal(cc128Off.meta.perms.X, false);
  const mInf = makeInfiniteCap('cc128m', 1);
  const mOff = togglePerm('cc128m', mInf.metaRaw, 0n, true, 1, CC128M_PERM_BITS.find(p => p.key === 'Exec').mask, false).cap;
  assert.equal(mOff.meta.perms.Exec, false);
}

// 1. Infinite capabilities across all 4 formats
for (const fmtId of ['rv64y', 'rv32y', 'cc128', 'cc128m']) {
  const inf = makeInfiniteCap(fmtId, 1);
  assert.equal(inf.bounds.malformed, false, `${fmtId} infinite should be valid`);
  assert.equal(inf.bounds.isInfinite, true, `${fmtId} infinite should span full address space`);
  assert.equal(inf.bounds.base, 0n, `${fmtId} infinite base`);
}

// 2. RV64Y bounds encoding + SCBNDS / SCBNDSR / CADDI simulation
{
  const enc = computeBoundsEncoding('rv64y', 0x10000003n, 0x12345n, 1);
  assert.equal(enc.exact, false);
  assert.ok(enc.roundedBase <= 0x10000003n);
  assert.ok(enc.roundedTop >= 0x10000003n + 0x12345n);

  const stackPreset = buildPreset('rv64y', 'stack', 1);
  const stack = decodeCapability('rv64y', stackPreset.metaRaw, stackPreset.addr, stackPreset.tag, { lvbits: 1 });
  assert.equal(stack.bounds.inBounds, true);
  assert.equal(stack.bounds.length, 0x1000n);

  const stepOob = simulateInstruction(stack, 'CADDI', { imm: 0x100n }, 1);
  assert.equal(stepOob.next.tag, true, 'OOB within representable window keeps tag');
  assert.equal(stepOob.next.bounds.inBounds, false);

  const stepUnrep = simulateInstruction(stack, 'CADDI', { imm: 0x100000n }, 1);
  assert.equal(stepUnrep.next.tag, false, 'Unrepresentable CADDI clears tag');
}

// 3. RV64Y & RV32Y lvbits=0 and LG depends on C legalization
{
  const infLv0 = makeInfiniteCap('rv64y', 0);
  assert.equal(infLv0.meta.permsValid, true);
  assert.equal(infLv0.meta.perms.LG, false);
  assert.equal(infLv0.meta.perms.SL, false);

  // Requesting R|LG without C must drop LG via C legalize_permissions
  const infLv1 = makeInfiniteCap('rv64y', 1);
  const legal = legalizePerms('rv64y', infLv1.metaRaw, 0n, true, 1, RVY_PERM_BITS.R | RVY_PERM_BITS.LG);
  assert.equal(Boolean(legal & RVY_PERM_BITS.R), true);
  assert.equal(Boolean(legal & RVY_PERM_BITS.LG), false);

  const resNoC = setPerms('rv64y', infLv1.metaRaw, 0n, true, 1, RVY_PERM_BITS.R | RVY_PERM_BITS.LG);
  const decNoC = resNoC.cap;
  assert.equal(decNoC.meta.perms.R, true);
  assert.equal(decNoC.meta.perms.C, false);
  assert.equal(decNoC.meta.perms.LG, false, 'LG must be dropped when C is absent');

  // RV64Y P=1 with X=0 must report illegal permissions encoding
  const illegalMode = decNoC.metaRaw | (1n << 44n);
  const decIllegal = decodeCapability('rv64y', illegalMode, 0n, true, { lvbits: 1 });
  assert.equal(decIllegal.meta.permsValid, false, 'P=1 with X=0 is illegal');
}

// 4. Unified WASM mutators across formats
{
  // RV64Y: setAddr, setBounds (exact + rounded + monotonicity), andPerms, setSwPerms, setLevel, setMode, setOtype
  const stackPreset = buildPreset('rv64y', 'stack', 1);
  const moved = setAddr('rv64y', stackPreset.metaRaw, stackPreset.addr, true, 1, stackPreset.addr - 0x80n);
  assert.equal(moved.cap.tag, true);
  assert.equal(moved.cap.addr, stackPreset.addr - 0x80n);

  const unrepMove = setAddr('rv64y', stackPreset.metaRaw, stackPreset.addr, true, 1, stackPreset.addr + 0x1000000n);
  assert.equal(unrepMove.cap.tag, false, 'Unrepresentable setAddr clears tag');

  const tight = setBounds('rv64y', moved.cap.metaRaw, moved.cap.addr, true, 1, 0x40n, true);
  assert.equal(tight.exact, true);
  assert.equal(tight.cap.tag, true);
  assert.equal(tight.cap.bounds.length, 0x40n);

  const rounded = setBounds('rv64y', moved.cap.metaRaw, moved.cap.addr + 3n, true, 1, 0x10000n, false);
  assert.equal(rounded.exact, false);
  assert.equal(rounded.cap.tag, false, 'Non-monotonic setBounds clears tag');

  const masked = andPerms('rv64y', stackPreset.metaRaw, stackPreset.addr, true, 1, RVY_PERM_BITS.R | RVY_PERM_BITS.W);
  assert.equal(masked.cap.meta.perms.R, true);
  assert.equal(masked.cap.meta.perms.W, true);
  assert.equal(masked.cap.meta.perms.C, false);

  const withSw = setSwPerms('rv64y', masked.cap.metaRaw, stackPreset.addr, true, 1, 0xa);
  assert.equal(withSw.cap.meta.sdp, 0xa);

  const noGl = setLevel('rv64y', withSw.cap.metaRaw, stackPreset.addr, true, 1, 0);
  assert.equal(noGl.cap.meta.gl, 0);

  const sentry = buildPreset('rv64y', 'sentry', 1);
  const intMode = setMode('rv64y', sentry.metaRaw, sentry.addr, true, 1, 1);
  assert.equal(intMode.cap.meta.mode, 1);
  const unsealed = setOtype('rv64y', intMode.cap.metaRaw, sentry.addr, true, 1, OTYPES.rv64y.UNSEALED, false);
  assert.equal(unsealed.cap.meta.sealed, false);

  // RV32Y: setPerms & setMode
  const rv32Sentry = buildPreset('rv32y', 'sentry', 1);
  const rv32Int = setMode('rv32y', rv32Sentry.metaRaw, rv32Sentry.addr, true, 1, 1);
  assert.equal(rv32Int.cap.meta.mode, 1);

  // CC128: setSwPerms & setOtype
  const cc128Inf = makeInfiniteCap('cc128', 1);
  const cc128Sw = setSwPerms('cc128', cc128Inf.metaRaw, 0x1000n, true, 1, 0x5);
  assert.equal(cc128Sw.cap.meta.uperms, 0x5);
  const cc128Sealed = setOtype('cc128', cc128Sw.cap.metaRaw, 0x1000n, true, 1, OTYPES.cc128.SENTRY, true);
  assert.equal(cc128Sealed.cap.meta.sealed, true);

  // Morello: TBI preserved in addr, stripped by boundsAddr, setBounds & setPerms work on mem polarity
  const mHeap = buildPreset('cc128m', 'unaligned', 1);
  const mBaddr = boundsAddr('cc128m', mHeap.addr);
  assert.equal(mBaddr, mHeap.addr & 0x00ffffffffffffffn);
  const mDec = decodeCapability('cc128m', mHeap.metaRaw, mHeap.addr, true);
  assert.equal(mDec.meta.flags, 0x42, 'Morello TBI flags preserved in addr[63:56]');
  assert.equal(mDec.bounds.malformed, false);
  assert.equal(isRepresentable('cc128m', mDec.metaRaw, mDec.addr, mDec.addr + 0x100n), true);

  const mNarrow = setBounds('cc128m', mDec.metaRaw, mDec.addr, true, 1, 0x80n, true);
  assert.equal(mNarrow.cap.meta.flags, 0x42);
  assert.equal(mNarrow.cap.bounds.length, 0x80n);

  const mSw = setSwPerms('cc128m', mDec.metaRaw, mDec.addr, true, 1, 0x3);
  assert.equal(mSw.cap.meta.perms.U0, true);
  assert.equal(mSw.cap.meta.perms.U1, true);
  assert.equal(mSw.cap.meta.perms.U2, false);
}

// 5. Representable range geometry R for v9/Morello (top-3-bits) and RVY (full W-bit)
{
  for (const fmtId of ['cc128', 'cc128m', 'rv64y']) {
    const enc = computeBoundsEncoding(fmtId, 0x100020n, 0x20000n, 1);
    const inf = makeInfiniteCap(fmtId, 1);
    const meta = (inf.metaRaw & ~FORMATS[fmtId].ebtMask) | (enc.boundsBits & FORMATS[fmtId].ebtMask);
    const cap = decodeCapability(fmtId, meta, 0x100020n, true);
    assert.equal(cap.bounds.malformed, false);
    assert.ok(cap.bounds.E > 0, `${fmtId} should use internal exponent`);
    const width = fmtId === 'cc128m' ? 16 : 14;
    if (fmtId === 'rv64y') {
      const expectedR = (cap.bounds.B - (1n << BigInt(width - 2))) & ((1n << BigInt(width)) - 1n);
      assert.equal(cap.bounds.R, expectedR, `${fmtId} R must match (B - 2^(W-2)) mod 2^W`);
    } else {
      const shift = BigInt(width - 3);
      const B3 = (cap.bounds.B >> shift) & 7n;
      const expectedR = ((B3 - 1n) & 7n) << shift;
      assert.equal(cap.bounds.R, expectedR, `${fmtId} R must match ((B3 - 1) & 7) << (W - 3)`);
    }
    assert.ok(cap.bounds.repMax > cap.bounds.repMin);
    assert.ok(cap.bounds.base >= cap.bounds.repMin && cap.bounds.top <= cap.bounds.repMax);
  }
}

// 6. Unified hex parsing, textual cap formatting, and URL hash round-trip
{
  const parsedSep = parseCapHexInput('0xf00da80009018402_0000000080001120', FORMATS.rv64y);
  assert.deepEqual(parsedSep, { hi: 0xf00da80009018402n, lo: 0x0000000080001120n });
  const parsedContig = parseCapHexInput('f00da800090184020000000080001120', FORMATS.rv64y);
  assert.deepEqual(parsedContig, { hi: 0xf00da80009018402n, lo: 0x0000000080001120n });
  const parsed32 = parseCapHexInput('0xd1000000 0x80000000', FORMATS.rv32y);
  assert.deepEqual(parsed32, { hi: 0xd1000000n, lo: 0x80000000n });
  assert.equal(parseCapHexInput('not-hex', FORMATS.rv64y), null);
  assert.equal(parseCapHexInput('', FORMATS.rv64y), null);
  assert.equal(parseNumInput(''), null);
  assert.equal(parseNumInput('   '), null);

  const sentry = buildPreset('rv64y', 'sentry', 1);
  const sentryCap = decodeCapability('rv64y', sentry.metaRaw, sentry.addr, sentry.tag, { lvbits: 1 });
  const txt = formatCapText(sentryCap, 1);
  assert.ok(txt.startsWith('0x80001040 ['), txt);
  assert.ok(txt.includes('(sentry)'), txt);

  const hash = encodeStateHash({
    fmtId: 'rv64y', metaRaw: sentry.metaRaw, addr: sentry.addr, tag: true, lvbits: 0, cc128MemXor: true,
  });
  const dec = decodeStateHash('#' + hash, ['rv64y', 'rv32y', 'cc128', 'cc128m']);
  assert.equal(dec.fmtId, 'rv64y');
  assert.equal(dec.metaRaw, sentry.metaRaw);
  assert.equal(dec.addr, sentry.addr);
  assert.equal(dec.tag, true);
  assert.equal(dec.lvbits, 0);
  assert.equal(decodeStateHash('#fmt=invalid&hi=0&lo=0', ['rv64y']), null);
}

// 7. Assembly instruction parser & CLRTAG simulation
{
  assert.deepEqual(parseInstruction('caddi ca0, ca0, 0x100', 'rv64y'), {
    ok: true, op: 'CADDI', params: { imm: 0x100n }, cmd: 'caddi ca0, ca0, 0x100',
  });
  assert.deepEqual(parseInstruction('cincoffset -0x20 // back', 'cc128'), {
    ok: true, op: 'CADDI', params: { imm: -0x20n }, cmd: 'cincoffset -0x20',
  });
  assert.deepEqual(parseInstruction('scbnds ca0, ca0, 0x800', 'rv64y'), {
    ok: true, op: 'SCBNDS', params: { length: 0x800n }, cmd: 'scbnds ca0, ca0, 0x800',
  });
  assert.deepEqual(parseInstruction('scbndsr 0x12345', 'rv64y'), {
    ok: true, op: 'SCBNDSR', params: { length: 0x12345n }, cmd: 'scbndsr 0x12345',
  });
  const ac = parseInstruction('acperm ca0, ca0, R|W|C', 'rv64y');
  assert.equal(ac.ok, true);
  assert.equal(ac.op, 'ACPERM');
  assert.equal(ac.params.mask, BigInt(RVY_PERM_BITS.R | RVY_PERM_BITS.W | RVY_PERM_BITS.C));

  const acShort = parseInstruction('candperm r lc', 'cc128');
  assert.equal(acShort.ok, true);
  assert.equal(acShort.op, 'ACPERM');
  assert.ok(acShort.params.mask > 0n);

  assert.deepEqual(parseInstruction('scmode ca0, int', 'rv64y'), {
    ok: true, op: 'SCMODE', params: { mode: 1 }, cmd: 'scmode ca0, int',
  });
  assert.deepEqual(parseInstruction('scmode c0, executive', 'cc128m'), {
    ok: true, op: 'SCMODE', params: { mode: 1 }, cmd: 'scmode c0, executive',
  });
  assert.equal(parseInstruction('sentry ca0', 'rv64y').op, 'SENTRY');
  assert.equal(parseInstruction('clrtag c0', 'cc128m').op, 'CLRTAG');
  assert.equal(parseInstruction('bogus 123', 'rv64y').ok, false);
  assert.equal(parseInstruction('caddi', 'rv64y').ok, false);

  const inf = makeInfiniteCap('rv64y', 1);
  const cleared = simulateInstruction(inf, 'CLRTAG', {}, 1);
  assert.equal(cleared.next.tag, false, 'CLRTAG must clear tag');
  assert.equal(cleared.detaggedReason, 'Validity tag cleared');
}

console.log('ALL TESTS PASSED (RV64Y, RV32Y, CC128, MORELLO)');
