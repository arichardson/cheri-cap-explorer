import assert from 'node:assert/strict';
import {
  decodeStateHash,
  encodeStateHash,
  formatCapText,
  parseCapHexInput,
} from '../src/format.js';
import { FORMATS, RVY_PERM_BITS } from '../src/formats.js';
import { buildPreset, parseInstruction, simulateInstruction } from '../src/sim.js';
import {
  computeBoundsEncoding,
  decodeCapability,
  initWasm,
  isRepresentable,
  makeInfiniteCap,
  setRvyPerms,
} from '../src/wasm.js';

await initWasm();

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
  const metaNoC = setRvyPerms('rv64y', infLv1.metaRaw, 0n, true, 1, RVY_PERM_BITS.R | RVY_PERM_BITS.LG);
  const decNoC = decodeCapability('rv64y', metaNoC, 0n, true, { lvbits: 1 });
  assert.equal(decNoC.meta.perms.R, true);
  assert.equal(decNoC.meta.perms.C, false);
  assert.equal(decNoC.meta.perms.LG, false, 'LG must be dropped when C is absent');

  // RV64Y P=1 with X=0 must report illegal permissions encoding
  const illegalMode = decNoC.metaRaw | (1n << 44n);
  const decIllegal = decodeCapability('rv64y', illegalMode, 0n, true, { lvbits: 1 });
  assert.equal(decIllegal.meta.permsValid, false, 'P=1 with X=0 is illegal');
}

// 4. Morello TBI flags & representability
{
  const heap = buildPreset('cc128m', 'unaligned', 1);
  const dec = decodeCapability('cc128m', heap.metaRaw, heap.addr, heap.tag);
  assert.equal(dec.meta.flags, 0x42, 'Morello TBI flags preserved in addr[63:56]');
  assert.equal(dec.bounds.malformed, false);
  assert.equal(isRepresentable('cc128m', dec.metaRaw, dec.addr, dec.addr + 0x100n), true);
}

// 5. Unified hex parsing, textual cap formatting, and URL hash round-trip
{
  const parsedSep = parseCapHexInput('0xf00da80009018402_0000000080001120', FORMATS.rv64y);
  assert.deepEqual(parsedSep, { hi: 0xf00da80009018402n, lo: 0x0000000080001120n });
  const parsedContig = parseCapHexInput('f00da800090184020000000080001120', FORMATS.rv64y);
  assert.deepEqual(parsedContig, { hi: 0xf00da80009018402n, lo: 0x0000000080001120n });
  const parsed32 = parseCapHexInput('0xd1000000 0x80000000', FORMATS.rv32y);
  assert.deepEqual(parsed32, { hi: 0xd1000000n, lo: 0x80000000n });
  assert.equal(parseCapHexInput('not-hex', FORMATS.rv64y), null);
  assert.equal(parseCapHexInput('', FORMATS.rv64y), null);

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

// 6. Assembly instruction parser & CLRTAG simulation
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
