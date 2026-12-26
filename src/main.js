// Application state, event wiring, resizable splitters, theme toggle, and bootstrap.

import {
  decodeStateHash,
  encodeStateHash,
  fmtHex,
  formatCapText,
  parseCapHexInput,
  parseNumInput,
  setFieldError,
} from './format.js';
import {
  getRulerLayout,
  renderBatchDump,
  renderBitRibbon,
  renderBuilder,
  renderDiff,
  renderInspector,
  renderRegBar,
  renderRepDiagram,
  renderSimQuickChips,
  renderSimTrace,
  renderStatusBar,
} from './render.js';
import {
  buildPreset,
  getQuickInstructions,
  parseInstruction,
  simulateInstruction,
} from './sim.js';
import {
  CC128_MEM_XOR_MASK,
  FORMATS,
  OTYPES,
  boundsAddr,
  computeBoundsEncoding,
  decodeCapability,
  initWasm,
  makeInfiniteCap,
  permMask,
  replaceBoundsBits,
  setOtype,
  setPerms,
} from './wasm.js';

const FMT_ORDER = ['rv64y', 'rv32y', 'cc128', 'cc128m'];

const state = {
  fmtId: 'rv64y',
  lvbits: 1,
  cc128MemXor: true,
  metaRaw: 0n,
  addr: 0n,
  tag: true,
  refMetaRaw: 0n,
  refAddr: 0n,
  activePreset: 'stack',
  presetSnapshot: null,
  selectedFieldId: null,
  boundsZoom: 'region',
  simLog: [],
  simActiveStep: 0,
  cmdHistory: [],
};

let sliderAnchor = null;
let booted = false;
let hashTimer = null;
let cmdHistoryIdx = -1;
let dumpUserEdited = false;

function announce(msg) {
  const el = document.getElementById('sr-status');
  if (!el) return;
  el.textContent = '';
  requestAnimationFrame(() => { el.textContent = msg; });
}

function scheduleHashSync() {
  if (!booted) return;
  clearTimeout(hashTimer);
  hashTimer = setTimeout(() => {
    const nextHash = `#${encodeStateHash(state)}`;
    if (location.hash !== nextHash) {
      history.replaceState(null, '', nextHash);
    }
  }, 250);
}

function flushHashSync() {
  clearTimeout(hashTimer);
  const nextHash = `#${encodeStateHash(state)}`;
  if (location.hash !== nextHash) {
    history.replaceState(null, '', nextHash);
  }
}

function applyHashState(hashStr) {
  const parsed = decodeStateHash(hashStr, FMT_ORDER);
  if (!parsed) return false;
  const fmt = FORMATS[parsed.fmtId];
  state.fmtId = parsed.fmtId;
  state.lvbits = parsed.lvbits;
  state.cc128MemXor = parsed.cc128MemXor;
  state.metaRaw = parsed.metaRaw & fmt.metaMask;
  state.addr = parsed.addr & fmt.addrMask;
  state.tag = parsed.tag;
  state.presetSnapshot = null;
  const lvCb = document.getElementById('zylevels1-toggle');
  if (lvCb) lvCb.checked = Boolean(state.lvbits);
  const lvLbl = document.querySelector('#zylevels1-wrap .mono');
  if (lvLbl) lvLbl.textContent = `lvbits=${state.lvbits}`;
  const xorCb = document.getElementById('cc128-xor-toggle');
  if (xorCb) xorCb.checked = Boolean(state.cc128MemXor);
  const inf = makeInfiniteCap(state.fmtId, state.lvbits);
  state.refMetaRaw = inf.metaRaw;
  state.refAddr = 0n;
  setFieldError(document.getElementById('cap-hex-input'), document.getElementById('cap-hex-error'), null);
  renderAll();
  seedSimLog(currentCap(), 'initial');
  refreshSimQuickChips();
  return true;
}

function fmtTraceBounds(cap) {
  if (cap.bounds.malformed) return 'malformed';
  return `[0x${cap.bounds.base.toString(16)}, 0x${cap.bounds.top.toString(16)})`;
}

function seedSimLog(cap, label = 'initial') {
  state.simLog = [{
    step: 0,
    cmd: label,
    metaRaw: cap.metaRaw,
    addr: cap.addr,
    tag: cap.tag,
    addrText: fmtHex(cap.addr, 0),
    boundsText: fmtTraceBounds(cap),
    addrChanged: false,
    boundsChanged: false,
    tagCleared: false,
    effect: cap.tag ? 'valid' : 'untagged',
  }];
  state.simActiveStep = 0;
  const errEl = document.getElementById('sim-cmd-error');
  if (errEl) {
    errEl.textContent = '';
    errEl.classList.add('hidden');
  }
  document.getElementById('sim-cmd-input')?.removeAttribute('aria-invalid');
  renderSimTrace(state, restoreSimStep);
}

function restoreSimStep(idx) {
  const entry = state.simLog[idx];
  if (!entry) return;
  state.metaRaw = entry.metaRaw;
  state.addr = entry.addr;
  state.tag = entry.tag;
  state.simActiveStep = idx;
  renderSimTrace(state, restoreSimStep);
  renderAll();
  announce(`Restored step #${entry.step}: ${entry.cmd}`);
}

function runSimCommand(rawLine) {
  const inputEl = document.getElementById('sim-cmd-input');
  const errEl = document.getElementById('sim-cmd-error');
  const parsed = parseInstruction(rawLine, state.fmtId);
  if (!parsed.ok) {
    if (errEl) {
      errEl.textContent = parsed.error;
      errEl.classList.remove('hidden');
    }
    inputEl?.setAttribute('aria-invalid', 'true');
    return;
  }
  if (errEl) {
    errEl.textContent = '';
    errEl.classList.add('hidden');
  }
  inputEl?.removeAttribute('aria-invalid');

  if (state.cmdHistory[state.cmdHistory.length - 1] !== parsed.cmd) {
    state.cmdHistory.push(parsed.cmd);
    if (state.cmdHistory.length > 50) state.cmdHistory.shift();
  }
  cmdHistoryIdx = -1;

  const cur = currentCap();
  const prevBounds = fmtTraceBounds(cur);
  const res = simulateInstruction(cur, parsed.op, parsed.params, state.lvbits);
  const nextBounds = fmtTraceBounds(res.next);
  const tagCleared = Boolean(cur.tag && !res.next.tag);

  state.metaRaw = res.next.metaRaw;
  state.addr = res.next.addr;
  state.tag = res.next.tag;

  const nextStep = (state.simActiveStep >= 0 && state.simActiveStep < state.simLog.length - 1)
    ? state.simActiveStep + 1
    : state.simLog.length;
  if (nextStep < state.simLog.length) {
    state.simLog = state.simLog.slice(0, nextStep);
  }
  state.simLog.push({
    step: nextStep,
    cmd: parsed.cmd,
    metaRaw: res.next.metaRaw,
    addr: res.next.addr,
    tag: res.next.tag,
    addrText: fmtHex(res.next.addr, 0),
    boundsText: nextBounds,
    addrChanged: res.next.addr !== cur.addr,
    boundsChanged: nextBounds !== prevBounds,
    tagCleared,
    effect: res.detaggedReason || res.notes.join(' · ') || 'ok',
  });
  state.simActiveStep = nextStep;
  renderSimTrace(state, restoreSimStep);
  renderAll();

  const wrap = document.getElementById('sim-trace-wrap');
  if (wrap) wrap.scrollTop = wrap.scrollHeight;
  announce(`${parsed.cmd}: tag ${res.next.tag ? 1 : 0}. ${res.notes.join('. ')}`);
}

function refreshSimQuickChips() {
  const cmds = getQuickInstructions(state.fmtId);
  const inputEl = document.getElementById('sim-cmd-input');
  if (inputEl && cmds.length) inputEl.placeholder = cmds[0].cmd;
  renderSimQuickChips(cmds, (cmd) => {
    if (inputEl) inputEl.value = cmd;
    runSimCommand(cmd);
  });
}

function currentCap() {
  return decodeCapability(state.fmtId, state.metaRaw, state.addr, state.tag, { lvbits: state.lvbits });
}

function matchesPresetSnapshot() {
  const snap = state.presetSnapshot;
  if (!snap) return false;
  return snap.fmtId === state.fmtId
    && snap.lvbits === state.lvbits
    && snap.metaRaw === state.metaRaw
    && snap.addr === state.addr
    && snap.tag === state.tag;
}

function renderAll() {
  const cap = currentCap();

  const badge = document.getElementById('engine-badge');
  if (badge) badge.textContent = 'WASM · cheri-compressed-cap';

  document.querySelectorAll('.fmt-btn').forEach(btn => {
    btn.setAttribute('aria-pressed', String(btn.dataset.fmt === state.fmtId));
  });
  const presetSel = document.getElementById('preset-select');
  if (presetSel) {
    presetSel.value = matchesPresetSnapshot() ? state.activePreset : 'custom';
  }
  document.getElementById('zylevels1-wrap').classList.toggle('hidden', state.fmtId !== 'rv64y' && state.fmtId !== 'rv32y');
  document.getElementById('cc128-xor-wrap').classList.toggle('hidden', state.fmtId !== 'cc128');

  if (state.simActiveStep >= 0 && state.simLog[state.simActiveStep]) {
    const activeEntry = state.simLog[state.simActiveStep];
    if (activeEntry.metaRaw !== state.metaRaw || activeEntry.addr !== state.addr || activeEntry.tag !== state.tag) {
      state.simActiveStep = -1;
      renderSimTrace(state, restoreSimStep);
    }
  }

  const tagBtn = document.getElementById('tag-toggle-btn');
  tagBtn.setAttribute('aria-pressed', String(cap.tag));
  const tagText = document.getElementById('tag-toggle-text');
  if (tagText) tagText.textContent = cap.tag ? 'tag 1' : 'tag 0';

  renderRegBar(cap, state);
  renderStatusBar(cap, state);
  renderBitRibbon(cap, state, renderAll);
  renderRepDiagram(cap, state, sliderAnchor);
  renderInspector(cap, state, renderAll);
  if (!document.getElementById('panel-builder').hasAttribute('hidden')) renderBuilder(state);
  if (!document.getElementById('panel-diff').hasAttribute('hidden')) renderDiff(cap, state);
  scheduleHashSync();
}

function applyPreset(name) {
  const preset = buildPreset(state.fmtId, name, state.lvbits);
  state.metaRaw = preset.metaRaw;
  state.addr = preset.addr;
  state.tag = preset.tag;
  state.activePreset = name;
  state.presetSnapshot = {
    fmtId: state.fmtId,
    lvbits: state.lvbits,
    metaRaw: state.metaRaw,
    addr: state.addr,
    tag: state.tag,
  };
  const presetSel = document.getElementById('preset-select');
  if (presetSel) presetSel.value = name;
  setFieldError(document.getElementById('cap-hex-input'), document.getElementById('cap-hex-error'), null);
  renderAll();
  seedSimLog(currentCap(), 'initial');
  refreshSimQuickChips();
}

function applyBoundsAddr(nextBoundsAddr) {
  const fmt = FORMATS[state.fmtId];
  state.addr = ((state.addr & ~fmt.cursorMask) | (nextBoundsAddr & fmt.cursorMask)) & fmt.addrMask;
}

function stepAddrByGranule(dir, mult = 1n) {
  const cap = currentCap();
  if (cap.bounds.malformed) return;
  const delta = cap.bounds.granularity * mult * BigInt(dir);
  applyBoundsAddr(boundsAddr(state.fmtId, state.addr) + delta);
  renderAll();
}

let activateSecondaryTab = () => {};
let setMobilePane = () => {};

function wireSecondaryTabs() {
  const tabBtns = Array.from(document.querySelectorAll('#pane-tools [role="tab"]'));
  const tabPanels = Array.from(document.querySelectorAll('#pane-tools [role="tabpanel"]'));

  const activateTab = (tabId) => {
    tabBtns.forEach(t => {
      const sel = t.id === tabId;
      t.setAttribute('aria-selected', String(sel));
      t.tabIndex = sel ? 0 : -1;
    });
    tabPanels.forEach(p => {
      const match = p.getAttribute('aria-labelledby') === tabId;
      if (match) p.removeAttribute('hidden');
      else p.setAttribute('hidden', 'until-found');
    });
    const sweepCap = document.getElementById('sweep-caption');
    if (sweepCap) sweepCap.classList.toggle('hidden', tabId !== 'tab-builder');
    if (booted) {
      if (tabId === 'tab-builder') renderBuilder(state);
      else if (tabId === 'tab-diff') renderDiff(currentCap(), state);
    }
  };
  activateSecondaryTab = activateTab;

  tabBtns.forEach((btn, idx) => {
    btn.addEventListener('click', () => activateTab(btn.id));
    btn.addEventListener('keydown', e => {
      let nextIdx = null;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabBtns.length;
      else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabBtns.length) % tabBtns.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = tabBtns.length - 1;
      if (nextIdx !== null) {
        e.preventDefault();
        const next = tabBtns[nextIdx];
        next.focus();
        activateTab(next.id);
      }
    });
  });

  tabPanels.forEach(panel => {
    panel.addEventListener('beforematch', () => activateTab(panel.getAttribute('aria-labelledby')));
  });
}

function wireMobileTabs() {
  const wb = document.getElementById('workbench');
  const mobileBtns = Array.from(document.querySelectorAll('.mobile-tab'));

  const selectPane = (pane) => {
    if (wb) wb.dataset.mobilePane = pane;
    mobileBtns.forEach(b => {
      const sel = b.dataset.mobilePane === pane;
      b.setAttribute('aria-selected', String(sel));
      b.tabIndex = sel ? 0 : -1;
    });
    if (pane === 'builder') activateSecondaryTab('tab-builder');
    else if (pane === 'diff') activateSecondaryTab('tab-diff');
  };
  setMobilePane = selectPane;

  mobileBtns.forEach((btn, idx) => {
    btn.addEventListener('click', () => selectPane(btn.dataset.mobilePane));
    btn.addEventListener('keydown', e => {
      let nextIdx = null;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % mobileBtns.length;
      else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + mobileBtns.length) % mobileBtns.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = mobileBtns.length - 1;
      if (nextIdx !== null) {
        e.preventDefault();
        const next = mobileBtns[nextIdx];
        next.focus();
        selectPane(next.dataset.mobilePane);
      }
    });
  });
}

function wireSplitters() {
  const wb = document.getElementById('workbench');
  const colL = document.getElementById('col-left');
  const colR = document.getElementById('col-right');

  const bindDrag = (el, onMove, onReset) => {
    if (!el) return;
    el.addEventListener('pointerdown', (e) => {
      e.preventDefault();
      el.setPointerCapture(e.pointerId);
      el.classList.add('dragging');
      const move = (ev) => onMove(ev);
      const up = () => {
        el.classList.remove('dragging');
        el.removeEventListener('pointermove', move);
        el.removeEventListener('pointerup', up);
        el.removeEventListener('pointercancel', up);
      };
      el.addEventListener('pointermove', move);
      el.addEventListener('pointerup', up);
      el.addEventListener('pointercancel', up);
    });
    el.addEventListener('dblclick', onReset);
  };

  bindDrag(document.getElementById('gutter-main-v'), (e) => {
    const r = wb.getBoundingClientRect();
    const pct = Math.max(32, Math.min(72, ((e.clientX - r.left) / r.width) * 100));
    wb.style.setProperty('--left-w', `${pct.toFixed(1)}%`);
  }, () => wb.style.removeProperty('--left-w'));

  bindDrag(document.getElementById('gutter-left-h'), (e) => {
    const r = colL.getBoundingClientRect();
    const pct = Math.max(25, Math.min(75, ((e.clientY - r.top) / r.height) * 100));
    colL.style.setProperty('--left-top-h', `${pct.toFixed(1)}%`);
  }, () => colL.style.removeProperty('--left-top-h'));

  bindDrag(document.getElementById('gutter-right-h'), (e) => {
    const r = colR.getBoundingClientRect();
    const pct = Math.max(22, Math.min(75, ((e.clientY - r.top) / r.height) * 100));
    colR.style.setProperty('--right-top-h', `${pct.toFixed(1)}%`);
  }, () => colR.style.removeProperty('--right-top-h'));
}

function wireThemeToggle() {
  const STORAGE_KEY = 'cheri-color-scheme';
  const meta = document.querySelector('meta[name="color-scheme"]');
  const themeColorMeta = document.querySelector('meta[name="theme-color"]');
  const toggleBtn = document.getElementById('theme-toggle');
  const isDark = () => meta.content !== 'light';
  const syncBtn = () => {
    const dark = isDark();
    if (themeColorMeta) themeColorMeta.content = dark ? '#252526' : '#f3f4f6';
    if (!toggleBtn) return;
    toggleBtn.setAttribute('aria-pressed', String(dark));
    toggleBtn.title = dark ? 'Switch to light IDE theme' : 'Switch to dark IDE theme';
  };
  toggleBtn?.addEventListener('click', () => {
    const next = isDark() ? 'light' : 'dark';
    meta.content = next;
    try { localStorage.setItem(STORAGE_KEY, next); } catch {}
    syncBtn();
  });
  addEventListener('storage', (e) => {
    if (e.key === STORAGE_KEY) {
      meta.content = e.newValue ?? 'dark';
      syncBtn();
    }
  });
  syncBtn();
}

function wireControls() {
  const inspectDumpCap = (cap) => {
    state.metaRaw = cap.metaRaw;
    state.addr = cap.addr;
    state.tag = cap.tag;
    renderAll();
    if (window.innerWidth <= 960) {
      setMobilePane('decode');
      window.scrollTo(0, 0);
    }
  };

  const loadSampleDump = () => {
    dumpUserEdited = false;
    const inf = makeInfiniteCap(state.fmtId, state.lvbits);
    const fmt = FORMATS[state.fmtId];
    const lv = state.lvbits ? 1 : 0;
    const mk = (base, len, addr, permKeys, seal = false, tag = true) => {
      const enc = computeBoundsEncoding(state.fmtId, base, len, lv);
      let m = replaceBoundsBits(state.fmtId, inf.metaRaw, enc.boundsBits);
      m = setPerms(state.fmtId, m, addr, tag, lv, permMask(state.fmtId, permKeys, lv), state.fmtId !== 'cc128m').cap.metaRaw;
      if (seal) {
        m = setOtype(state.fmtId, m, addr, tag, lv, OTYPES[state.fmtId].SENTRY, false).cap.metaRaw;
      }
      if (state.fmtId === 'cc128' && state.cc128MemXor) m ^= CC128_MEM_XOR_MASK;
      return `${fmtHex(m, fmt.hexDigits)} ${fmtHex(addr, fmt.hexDigits)} tag=${tag ? 1 : 0}`;
    };
    const is32 = state.fmtId === 'rv32y';
    const isM = state.fmtId === 'cc128m';
    const isV9 = state.fmtId === 'cc128';
    const execPerms = isM ? ['R', 'X', 'LC', 'ML', 'Exec', 'G'] : (isV9 ? ['G', 'X', 'R', 'LC'] : ['R', 'X', 'C', 'LM', 'LG', 'G']);
    const stackPerms = isM ? ['R', 'W', 'LC', 'SC', 'SL', 'ML', 'G'] : (isV9 ? ['G', 'R', 'W', 'LC', 'SC', 'SL'] : ['R', 'W', 'C', 'LM', 'LG', 'SL', 'G']);
    const dataPerms = isM ? ['R', 'W', 'LC', 'SC', 'ML', 'G'] : (isV9 ? ['G', 'R', 'W', 'LC', 'SC'] : ['R', 'W', 'C', 'LM', 'G']);
    const dataAddr = fmt.flagBits ? ((0x42n << BigInt(fmt.xlen - fmt.flagBits)) | 0x10000003n) : 0x10000003n;
    const lines = [
      `${isM ? 'c30' : 'cra'}   ${mk(is32 ? 0x80000000n : 0x80001000n, 0x4000n, is32 ? 0x80000120n : 0x80001120n, execPerms, true, true)}`,
      `csp   ${mk(is32 ? 0x7fffe000n : 0x3fffffe000n, 0x2000n, is32 ? 0x7fffff00n : 0x3ffffffe80n, stackPerms, false, true)}`,
      `${isM ? 'c0' : 'ca0'}   ${mk(0x10000003n, 0x12345n, dataAddr, dataPerms, false, true)}`,
      `${isM ? 'c1' : 'ca1'}   ${fmtHex(0n, fmt.hexDigits)} ${fmtHex(0n, fmt.hexDigits)} tag=0`,
    ];
    document.getElementById('dump-input').value = lines.join('\n');
    renderBatchDump(state, inspectDumpCap);
  };

  const switchFormat = (fmtId) => {
    state.fmtId = fmtId;
    state.selectedFieldId = null;
    const fmt = FORMATS[fmtId];

    const simInputEl = document.getElementById('sim-cmd-input');
    const simErrEl = document.getElementById('sim-cmd-error');
    if (simInputEl) {
      simInputEl.value = '';
      simInputEl.removeAttribute('aria-invalid');
    }
    if (simErrEl) {
      simErrEl.textContent = '';
      simErrEl.classList.add('hidden');
    }

    const bldBaseEl = document.getElementById('bld-base');
    const bldLenEl = document.getElementById('bld-len');
    if (bldBaseEl && bldLenEl) {
      const curBaseStr = bldBaseEl.value.trim().toLowerCase();
      const parsedBase = parseNumInput(curBaseStr);
      const isDefaultBase = curBaseStr === '0x0000000010000003' || curBaseStr === '0x10000003';
      if (isDefaultBase || parsedBase === null || parsedBase > fmt.addrMask) {
        bldBaseEl.value = fmtId === 'rv32y' ? '0x10000003' : '0x0000000010000003';
        if (isDefaultBase) {
          bldLenEl.value = fmtId === 'rv32y' ? '0x5555' : '0x12345';
        }
      }
    }

    const diffErrEl = document.getElementById('diff-error');
    if (diffErrEl) {
      diffErrEl.textContent = '';
      diffErrEl.classList.add('hidden');
    }

    const inf = makeInfiniteCap(state.fmtId, state.lvbits);
    state.refMetaRaw = inf.metaRaw;
    state.refAddr = 0n;
    applyPreset('stack');
    if (!dumpUserEdited) loadSampleDump();
    else renderBatchDump(state, inspectDumpCap);
  };

  window.__cheriSwitchFormat = switchFormat;

  document.querySelectorAll('.fmt-btn').forEach(btn => {
    btn.addEventListener('click', () => switchFormat(btn.dataset.fmt));
  });

  document.getElementById('preset-select')?.addEventListener('change', e => {
    if (e.target.value === 'custom') return;
    applyPreset(e.target.value);
  });

  document.getElementById('zylevels1-toggle').addEventListener('change', e => {
    state.lvbits = e.target.checked ? 1 : 0;
    const lbl = document.querySelector('#zylevels1-wrap .mono');
    if (lbl) lbl.textContent = `lvbits=${state.lvbits}`;
    renderAll();
  });

  document.getElementById('cc128-xor-toggle').addEventListener('change', e => {
    state.cc128MemXor = e.target.checked;
    renderAll();
  });

  document.getElementById('tag-toggle-btn').addEventListener('click', () => {
    state.tag = !state.tag;
    renderAll();
  });

  const capHexInput = document.getElementById('cap-hex-input');
  const capHexWrap = document.getElementById('cap-hex-wrap');
  const capHexOverlay = document.getElementById('cap-hex-overlay');
  const capHexErr = document.getElementById('cap-hex-error');
  capHexInput.addEventListener('scroll', () => {
    if (capHexOverlay) capHexOverlay.scrollLeft = capHexInput.scrollLeft;
  });
  capHexInput.addEventListener('input', () => {
    const fmt = FORMATS[state.fmtId];
    const parsed = parseCapHexInput(capHexInput.value, fmt);
    if (capHexOverlay) capHexOverlay.scrollLeft = capHexInput.scrollLeft;
    if (parsed === null) {
      setFieldError(capHexInput, capHexErr, 'Invalid hex — use 0x<hi>_<lo> or full hex digits');
      capHexWrap?.classList.add('is-raw');
      return;
    }
    setFieldError(capHexInput, capHexErr, null);
    state.metaRaw = (state.fmtId === 'cc128' && state.cc128MemXor) ? (parsed.hi ^ CC128_MEM_XOR_MASK) : parsed.hi;
    state.addr = parsed.lo;
    renderAll();
  });
  capHexInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      const parsed = parseCapHexInput(capHexInput.value, FORMATS[state.fmtId]);
      if (parsed === null) {
        e.preventDefault();
        setFieldError(capHexInput, capHexErr, 'Invalid hex — use 0x<hi>_<lo> or full hex digits');
        return;
      }
      e.preventDefault();
      setFieldError(capHexInput, capHexErr, null);
      capHexInput.blur();
      renderRegBar(currentCap(), state);
    } else if (e.key === 'Escape') {
      setFieldError(capHexInput, capHexErr, null);
      capHexInput.blur();
      renderRegBar(currentCap(), state);
    }
  });
  capHexInput.addEventListener('blur', () => {
    const wasInvalid = capHexInput.getAttribute('aria-invalid') === 'true';
    setFieldError(capHexInput, capHexErr, null);
    renderRegBar(currentCap(), state);
    if (wasInvalid) announce('Reverted invalid hex');
  });

  document.querySelectorAll('[data-bounds-zoom]').forEach(btn => {
    btn.addEventListener('click', () => {
      state.boundsZoom = btn.dataset.boundsZoom;
      document.querySelectorAll('[data-bounds-zoom]').forEach(b => {
        b.setAttribute('aria-pressed', String(b.dataset.boundsZoom === state.boundsZoom));
      });
      renderRepDiagram(currentCap(), state, sliderAnchor);
    });
  });

  const copyText = async (txt, okMsg) => {
    try {
      await navigator.clipboard.writeText(txt);
      announce(okMsg);
      return true;
    } catch {
      announce('Copy failed');
      return false;
    }
  };

  document.getElementById('cap-text-btn').addEventListener('click', async () => {
    const cap = currentCap();
    const txt = formatCapText(cap, state.lvbits);
    const valEl = document.getElementById('cap-text-val');
    if (await copyText(txt, 'Copied formatted capability string')) {
      if (valEl) {
        valEl.textContent = 'Copied!';
        setTimeout(() => { valEl.textContent = formatCapText(currentCap(), state.lvbits); }, 1100);
      }
    }
  });

  document.getElementById('copy-hex-btn').addEventListener('click', async () => {
    const cap = currentCap();
    const fmt = FORMATS[state.fmtId];
    const m = (state.fmtId === 'cc128' && state.cc128MemXor) ? cap.metaMem : cap.metaRaw;
    const txt = `${fmtHex(m, fmt.hexDigits)}_${fmtHex(cap.addr, fmt.hexDigits).slice(2)}`;
    await copyText(txt, 'Copied raw capability hex');
  });

  document.getElementById('share-link-btn').addEventListener('click', async () => {
    flushHashSync();
    const labelEl = document.getElementById('share-link-text');
    if (await copyText(location.href, 'Copied share link')) {
      if (labelEl) {
        labelEl.textContent = 'Copied!';
        setTimeout(() => { labelEl.textContent = 'Share link'; }, 1200);
      }
    }
  });

  const applyBuilderBounds = (exact, btnEl) => {
    const fmt = FORMATS[state.fmtId];
    const baseEl = document.getElementById('bld-base');
    const lenEl = document.getElementById('bld-len');
    const parsedBase = parseNumInput(baseEl.value);
    const parsedLen = parseNumInput(lenEl.value);
    if (parsedBase === null) {
      renderBuilder(state);
      baseEl.focus();
      return;
    }
    if (parsedLen === null || parsedLen < 0n) {
      renderBuilder(state);
      lenEl.focus();
      return;
    }
    const prev = currentCap();
    const prevBounds = fmtTraceBounds(prev);
    const base = parsedBase & fmt.addrMask;
    const enc = computeBoundsEncoding(state.fmtId, base, parsedLen, state.lvbits);
    state.addr = base;
    state.metaRaw = replaceBoundsBits(state.fmtId, state.metaRaw, enc.boundsBits);
    if (exact && !enc.exact) state.tag = false;
    const next = currentCap();
    const nextBounds = fmtTraceBounds(next);
    const tagCleared = Boolean(prev.tag && !next.tag);
    const nextStep = (state.simActiveStep >= 0 && state.simActiveStep < state.simLog.length - 1)
      ? state.simActiveStep + 1
      : state.simLog.length;
    if (nextStep < state.simLog.length) {
      state.simLog = state.simLog.slice(0, nextStep);
    }
    const opLabel = exact ? 'SCBNDS' : 'SCBNDSR';
    state.simLog.push({
      step: nextStep,
      cmd: `${opLabel} ${fmtHex(base, 0)}, ${fmtHex(parsedLen, 0)}`,
      metaRaw: next.metaRaw,
      addr: next.addr,
      tag: next.tag,
      addrText: fmtHex(next.addr, 0),
      boundsText: nextBounds,
      addrChanged: next.addr !== prev.addr,
      boundsChanged: nextBounds !== prevBounds,
      tagCleared,
      effect: tagCleared
        ? `Inexact bounds (align 2^${enc.alignBits}): SCBNDS cleared tag`
        : `${enc.exact ? 'Exact' : 'Rounded'} bounds applied (E=${enc.E})`,
    });
    state.simActiveStep = nextStep;
    renderSimTrace(state, restoreSimStep);
    renderAll();
    announce(`Applied ${opLabel} bounds to active capability`);
    if (btnEl) {
      const orig = exact ? 'Apply SCBNDS' : 'Apply SCBNDSR';
      btnEl.textContent = 'Applied';
      setTimeout(() => { btnEl.textContent = orig; }, 900);
    }
  };

  ['bld-base', 'bld-len'].forEach(id => document.getElementById(id).addEventListener('input', () => renderBuilder(state)));
  document.getElementById('bld-apply-exact').addEventListener('click', (e) => applyBuilderBounds(true, e.currentTarget));
  document.getElementById('bld-apply-round').addEventListener('click', (e) => applyBuilderBounds(false, e.currentTarget));

  const simForm = document.getElementById('sim-cmd-form');
  const simInput = document.getElementById('sim-cmd-input');
  simInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      if (e.isComposing || e.keyCode === 229) return;
      simForm.requestSubmit();
      return;
    }
    if (e.key === 'ArrowUp') {
      if (!state.cmdHistory.length) return;
      e.preventDefault();
      if (cmdHistoryIdx < 0) cmdHistoryIdx = state.cmdHistory.length - 1;
      else if (cmdHistoryIdx > 0) cmdHistoryIdx--;
      simInput.value = state.cmdHistory[cmdHistoryIdx];
    } else if (e.key === 'ArrowDown') {
      if (cmdHistoryIdx < 0) return;
      e.preventDefault();
      if (cmdHistoryIdx < state.cmdHistory.length - 1) {
        cmdHistoryIdx++;
        simInput.value = state.cmdHistory[cmdHistoryIdx];
      } else {
        cmdHistoryIdx = -1;
        simInput.value = '';
      }
    }
  });
  simForm.addEventListener('submit', (e) => {
    e.preventDefault();
    runSimCommand(simInput.value);
  });

  document.getElementById('sim-reset-btn').addEventListener('click', () => applyPreset('infinite'));
  document.getElementById('sim-clear-log-btn').addEventListener('click', () => {
    seedSimLog(currentCap(), 'initial');
  });

  const validateDiffInputs = () => {
    const metaEl = document.getElementById('diff-ref-meta');
    const addrEl = document.getElementById('diff-ref-addr');
    const errEl = document.getElementById('diff-error');
    const parsedMeta = parseNumInput(metaEl.value);
    const parsedAddr = parseNumInput(addrEl.value);
    const metaErr = parsedMeta === null ? 'Invalid reference metadata.' : null;
    const addrErr = parsedAddr === null ? 'Invalid reference address.' : null;
    setFieldError(metaEl, null, metaErr);
    setFieldError(addrEl, null, addrErr);
    const msg = [metaErr, addrErr].filter(Boolean).join(' ');
    if (errEl) {
      errEl.textContent = msg;
      errEl.classList.toggle('hidden', !msg);
    }
    return { parsedMeta, parsedAddr };
  };

  document.getElementById('diff-snapshot-btn').addEventListener('click', () => {
    state.refMetaRaw = state.metaRaw;
    state.refAddr = state.addr;
    const errEl = document.getElementById('diff-error');
    if (errEl) {
      errEl.textContent = '';
      errEl.classList.add('hidden');
    }
    document.getElementById('diff-ref-meta')?.setAttribute('aria-invalid', 'false');
    document.getElementById('diff-ref-addr')?.setAttribute('aria-invalid', 'false');
    renderDiff(currentCap(), state);
  });
  document.getElementById('diff-ref-meta').addEventListener('input', () => {
    const { parsedMeta } = validateDiffInputs();
    if (parsedMeta === null) return;
    state.refMetaRaw = parsedMeta & FORMATS[state.fmtId].metaMask;
    renderDiff(currentCap(), state);
  });
  document.getElementById('diff-ref-addr').addEventListener('input', () => {
    const { parsedAddr } = validateDiffInputs();
    if (parsedAddr === null) return;
    state.refAddr = parsedAddr & FORMATS[state.fmtId].addrMask;
    renderDiff(currentCap(), state);
  });

  document.getElementById('dump-input').addEventListener('input', () => {
    dumpUserEdited = true;
    renderBatchDump(state, inspectDumpCap);
  });
  document.getElementById('dump-sample-btn').addEventListener('click', loadSampleDump);
}

function wireShortcutsAndPopover() {
  const pop = document.getElementById('shortcuts-popover');
  const btn = document.getElementById('shortcuts-btn');
  if (pop && btn) {
    pop.addEventListener('toggle', ({ newState }) => {
      if (newState !== 'open' || CSS.supports('position-area', 'block-end')) return;
      const t = btn.getBoundingClientRect();
      const m = pop.getBoundingClientRect();
      const below = t.bottom + m.height + 6 <= innerHeight;
      pop.style.top = `${below ? t.bottom + 4 : Math.max(8, t.top - m.height - 4)}px`;
      pop.style.left = `${Math.max(8, Math.min(t.right - m.width, innerWidth - m.width - 8))}px`;
    });
  }

  document.addEventListener('keydown', (e) => {
    if (!booted) return;
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const target = e.target;
    const isEditable = target instanceof Element && (
      target.matches('input, textarea, select, [contenteditable=""], [contenteditable="true"]')
    );
    if (e.key === 'Escape') {
      if (pop?.matches(':popover-open')) {
        pop.hidePopover?.();
        return;
      }
      if (state.selectedFieldId) {
        const prevId = state.selectedFieldId;
        state.selectedFieldId = null;
        renderAll();
        document.querySelector(`#bit-ribbon .fld-hdr[data-field-id="${prevId}"]`)?.focus({ preventScroll: true });
      }
      return;
    }
    if (isEditable) return;

    if (['1', '2', '3', '4'].includes(e.key)) {
      const fmtId = FMT_ORDER[Number(e.key) - 1];
      if (fmtId && fmtId !== state.fmtId) {
        window.__cheriSwitchFormat?.(fmtId);
        announce(`Switched format to ${FORMATS[fmtId].name}`);
      }
      return;
    }
    if (e.key === 't' || e.key === 'T') {
      state.tag = !state.tag;
      renderAll();
      announce(`Validity tag ${state.tag ? '1' : '0'}`);
      return;
    }
    if (e.key === '/') {
      const instrInput = document.getElementById('sim-cmd-input');
      if (instrInput) {
        e.preventDefault();
        if (window.innerWidth <= 960) setMobilePane('effects');
        instrInput.focus();
      }
      return;
    }
    if (e.key === '?') {
      if (pop?.togglePopover) {
        e.preventDefault();
        pop.togglePopover();
      }
      return;
    }
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
      const ae = document.activeElement;
      const inWidget = ae instanceof Element && Boolean(ae.closest('[role="tablist"], [role="toolbar"], .bit-btn, .fld-hdr'));
      const canStep = ae === document.body || (ae instanceof Element && Boolean(ae.closest('[data-ruler-focus]')));
      if (!inWidget && canStep) {
        e.preventDefault();
        stepAddrByGranule(e.key === 'ArrowRight' ? 1 : -1, e.shiftKey ? 16n : 1n);
      }
    }
  });
}

function wireHoverLinking() {
  const pane = document.getElementById('pane-encoding');
  if (!pane) return;
  const DEFAULT_HTML = '<span class="meta-desktop">Click bit to flip · Click field header to edit</span><span class="meta-mobile">Tap field to edit</span>';

  const clearLinks = () => {
    document.querySelectorAll('.is-linked').forEach(el => el.classList.remove('is-linked'));
    const info = document.getElementById('bit-hover-info');
    if (info) info.innerHTML = DEFAULT_HTML;
  };

  const applyFromField = (fldBox, bitBtn = null) => {
    clearLinks();
    const fid = fldBox.dataset.fieldId;
    const targets = (fldBox.dataset.targets || '').split(/\s+/).filter(Boolean);
    document.querySelectorAll(`#bit-ribbon .fld-box[data-field-id="${fid}"]`).forEach(el => el.classList.add('is-linked'));
    document.querySelectorAll(`#cap-hex-overlay .hex-nib[data-fields~="${fid}"]`).forEach(el => el.classList.add('is-linked'));
    for (const t of targets) {
      document.querySelectorAll(`#pane-encoding [data-link-key="${t}"]`).forEach(el => el.classList.add('is-linked'));
    }
    const info = document.getElementById('bit-hover-info');
    if (info) {
      if (bitBtn) {
        info.textContent = `bit ${bitBtn.dataset.bit} · ${bitBtn.dataset.fname}${bitBtn.dataset.frange} = ${bitBtn.dataset.fval} — ${bitBtn.dataset.fdesc}`;
      } else {
        info.textContent = `${fldBox.dataset.fname}${fldBox.dataset.frange} = ${fldBox.dataset.fval} — ${fldBox.dataset.fdesc}`;
      }
    }
  };

  const applyFromLinkKey = (linkKey) => {
    clearLinks();
    const matchingIds = new Set();
    document.querySelectorAll('#bit-ribbon .fld-box').forEach(box => {
      const targets = (box.dataset.targets || '').split(/\s+/);
      if (targets.includes(linkKey)) {
        box.classList.add('is-linked');
        matchingIds.add(box.dataset.fieldId);
      }
    });
    matchingIds.forEach(fid => {
      document.querySelectorAll(`#cap-hex-overlay .hex-nib[data-fields~="${fid}"]`).forEach(el => el.classList.add('is-linked'));
    });
    document.querySelectorAll(`#pane-encoding [data-link-key="${linkKey}"]`).forEach(el => el.classList.add('is-linked'));
  };

  const handleEnter = (e) => {
    const t = e.target;
    if (!(t instanceof Element)) return;
    const bitBtn = t.closest('.bit-btn');
    const fldBox = t.closest('.fld-box');
    if (fldBox) {
      applyFromField(fldBox, bitBtn);
      return;
    }
    const linkEl = t.closest('[data-link-key]');
    if (linkEl) {
      applyFromLinkKey(linkEl.dataset.linkKey);
    }
  };

  const handleLeave = (e) => {
    const rel = e.relatedTarget;
    if (rel instanceof Element && pane.contains(rel)) {
      if (rel.closest('.fld-box') || rel.closest('[data-link-key]')) return;
    }
    clearLinks();
  };

  pane.addEventListener('mouseover', handleEnter);
  pane.addEventListener('mouseout', handleLeave);
  pane.addEventListener('focusin', handleEnter);
  pane.addEventListener('focusout', handleLeave);
}

function wireToolbarFocusgroup() {
  if ('focusGroup' in HTMLElement.prototype) return;
  const bar = document.querySelector('.toolbar[role="toolbar"]');
  if (!bar) return;
  const items = Array.from(bar.querySelectorAll('button:not([disabled])'));
  if (!items.length) return;
  items.forEach((b, i) => { b.tabIndex = i === 0 ? 0 : -1; });
  bar.addEventListener('focusin', ({ target }) => {
    if (items.includes(target)) {
      items.forEach((b) => { b.tabIndex = b === target ? 0 : -1; });
    }
  });
  bar.addEventListener('keydown', (e) => {
    if (e.target.tagName !== 'BUTTON') return;
    const idx = items.indexOf(e.target);
    if (idx < 0) return;
    const rtl = getComputedStyle(bar).direction === 'rtl';
    let nextIdx = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + (rtl ? -1 : 1) + items.length) % items.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx + (rtl ? 1 : -1) + items.length) % items.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = items.length - 1;
    if (nextIdx !== null) {
      e.preventDefault();
      items[nextIdx].focus();
    }
  });
}

function wireBoundsRuler() {
  const svg = document.getElementById('rep-svg');
  if (!svg) return;

  const setAddrPreservingTbi = applyBoundsAddr;

  const applyPointer = (e) => {
    if (!sliderAnchor) return;
    const rect = svg.getBoundingClientRect();
    if (rect.width <= 0) return;
    const layout = getRulerLayout(svg);
    const svgX = ((e.clientX - rect.left) / rect.width) * layout.viewW;
    const frac = (svgX - layout.x0) / layout.barW;
    const gran = sliderAnchor.granularity > 0n ? sliderAnchor.granularity : 1n;

    let rawAddr;
    if (sliderAnchor.level === 'bounds') {
      const clamped = Math.max(0, Math.min(1, frac));
      const len = sliderAnchor.top >= sliderAnchor.base ? sliderAnchor.top - sliderAnchor.base : 0n;
      const off = (len * BigInt(Math.round(clamped * 10000))) / 10000n;
      rawAddr = sliderAnchor.base + off;
      if (!e.altKey && gran > 1n) {
        const snapped = (off / gran) * gran;
        rawAddr = sliderAnchor.base + (snapped >= len && len >= gran ? len - gran : snapped);
      }
    } else {
      const clamped = Math.max(-0.04, Math.min(1.04, frac));
      const scaled = BigInt(Math.round(clamped * 10000));
      rawAddr = sliderAnchor.repMin + (sliderAnchor.span * scaled) / 10000n;
      if (e.shiftKey && gran > 1n) {
        rawAddr = (rawAddr / gran) * gran;
      }
    }
    setAddrPreservingTbi(rawAddr);
    renderAll();
  };

  svg.addEventListener('pointerdown', (e) => {
    if (!booted) return;
    const target = e.target instanceof Element ? e.target.closest('[data-drag-level]') : null;
    if (!target) return;
    const cap = currentCap();
    if (cap.bounds.malformed) return;
    const fmt = FORMATS[state.fmtId];
    const level = target.dataset.dragLevel;
    sliderAnchor = {
      level,
      repMin: cap.bounds.repMin,
      span: cap.bounds.repSpan > 0n ? cap.bounds.repSpan : fmt.maxTop,
      base: cap.bounds.base,
      top: cap.bounds.top,
      granularity: cap.bounds.granularity,
    };
    e.preventDefault();
    svg.focus({ preventScroll: true });
    svg.setPointerCapture(e.pointerId);
    applyPointer(e);
  });

  svg.addEventListener('pointermove', (e) => {
    if (!sliderAnchor) return;
    applyPointer(e);
  });

  const endDrag = () => {
    if (!sliderAnchor) return;
    sliderAnchor = null;
    renderAll();
  };
  svg.addEventListener('pointerup', endDrag);
  svg.addEventListener('pointercancel', endDrag);

  svg.addEventListener('keydown', (e) => {
    if (!booted) return;
    const cap = currentCap();
    if (cap.bounds.malformed) return;
    if (e.key === 'Home') {
      e.preventDefault();
      setAddrPreservingTbi(cap.bounds.base);
      renderAll();
    } else if (e.key === 'End') {
      e.preventDefault();
      const target = cap.bounds.top > cap.bounds.base
        ? cap.bounds.top - (cap.bounds.granularity > 0n ? cap.bounds.granularity : 1n)
        : cap.bounds.base;
      setAddrPreservingTbi(target);
      renderAll();
    }
  });

  if (typeof ResizeObserver !== 'undefined') {
    let lastCompact = null;
    const ro = new ResizeObserver(() => {
      const compact = getRulerLayout(svg).compact;
      if (booted && lastCompact !== null && compact !== lastCompact) {
        renderRepDiagram(currentCap(), state, sliderAnchor);
      }
      lastCompact = compact;
    });
    ro.observe(svg);
  }
}

function showBootError(msg) {
  if (typeof window.__cheriShowBootError === 'function') {
    window.__cheriShowBootError(msg);
    return;
  }
  const banner = document.getElementById('wasm-error-banner');
  if (banner) {
    banner.textContent = msg;
    banner.classList.remove('hidden');
  }
  const badge = document.getElementById('engine-badge');
  if (badge) badge.textContent = 'WASM · load error';
}

function wireInstallPrompt() {
  const installBtn = document.getElementById('install-app-btn');
  if (!installBtn) return;
  let deferredPrompt = null;

  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    deferredPrompt = e;
    installBtn.classList.remove('hidden');
  });

  installBtn.addEventListener('click', async () => {
    if (!deferredPrompt) return;
    const promptEvent = deferredPrompt;
    deferredPrompt = null;
    installBtn.classList.add('hidden');
    await promptEvent.prompt();
    const choice = await promptEvent.userChoice;
    if (choice?.outcome === 'accepted') {
      announce('App installation accepted');
    }
  });

  window.addEventListener('appinstalled', () => {
    deferredPrompt = null;
    installBtn.classList.add('hidden');
    announce('App installed');
  });
}

async function boot() {
  let wasmInitStarted = false;
  let wasmInitialized = false;
  try {
    wireThemeToggle();
    wireInstallPrompt();
    wireSplitters();
    wireSecondaryTabs();
    wireMobileTabs();
    wireToolbarFocusgroup();
    wireShortcutsAndPopover();
    wireHoverLinking();
    wireBoundsRuler();
    wasmInitStarted = true;
    await initWasm();
    wasmInitialized = true;
    wireControls();
    const initInf = makeInfiniteCap('rv64y', state.lvbits);
    state.refMetaRaw = initInf.metaRaw;
    state.refAddr = 0n;
    if (!applyHashState(location.hash)) {
      applyPreset('stack');
    }
    document.getElementById('dump-sample-btn').click();
    addEventListener('hashchange', () => applyHashState(location.hash));
    booted = true;
    window.__cheriBooted = true;
    if (
      'serviceWorker' in navigator
      && (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1')
    ) {
      navigator.serviceWorker.register('./sw.js', { scope: './' }).catch(() => {});
    }
  } catch (err) {
    const detail = err?.message || String(err);
    const msg = (wasmInitStarted && !wasmInitialized)
      ? `WebAssembly failed to initialize (${detail}). Serve this directory over HTTP (e.g. "make dev").`
      : `Application failed to initialize (${detail}). Try reloading the page.`;
    showBootError(msg);
    throw err;
  }
}

boot();
