import assert from 'node:assert/strict';
import { RVY_PERM_BITS } from '../src/formats.js';
import { buildPreset, simulateInstruction } from '../src/sim.js';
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

console.log('ALL TESTS PASSED (RV64Y, RV32Y, CC128, MORELLO)');
