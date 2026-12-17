// Application state, event wiring, resizable splitters, theme toggle, and bootstrap.

import { fmtHex, parseNumInput, permSummaryString, setBits } from './format.js';
import { CC128_MEM_XOR_MASK, FORMATS, OTYPES } from './formats.js';
import {
  renderBatchDump,
  renderBitRibbon,
  renderBuilder,
  renderDiff,
  renderInspector,
  renderRepDiagram,
  renderSimTrace,
  renderStatusBar,
} from './render.js';
import { buildPreset, simulateInstruction } from './sim.js';
import {
  computeBoundsEncoding,
  decodeCapability,
  initWasm,
  makeInfiniteCap,
  replaceBoundsBits,
} from './wasm.js';

const state = {
  fmtId: 'rv64y',
  lvbits: 1,
  cc128MemXor: true,
  metaRaw: 0n,
  addr: 0n,
  tag: true,
  refMetaRaw: 0n,
  refAddr: 0n,
  simLog: [],
};

let sliderAnchor = null;

function announce(msg) {
  const el = document.getElementById('sr-status');
  if (!el) return;
  el.textContent = '';
  requestAnimationFrame(() => { el.textContent = msg; });
}

function currentCap() {
  return decodeCapability(state.fmtId, state.metaRaw, state.addr, state.tag, { lvbits: state.lvbits });
}

function renderAll() {
  const cap = currentCap();
  const fmt = FORMATS[state.fmtId];

  const badge = document.getElementById('engine-badge');
  if (badge) badge.textContent = 'WASM · cheri-compressed-cap';

  document.querySelectorAll('.fmt-btn').forEach(btn => {
    btn.setAttribute('aria-pressed', String(btn.dataset.fmt === state.fmtId));
  });
  document.getElementById('zylevels1-wrap').classList.toggle('hidden', state.fmtId !== 'rv64y' && state.fmtId !== 'rv32y');
  document.getElementById('cc128-xor-wrap').classList.toggle('hidden', state.fmtId !== 'cc128');

  const tagBtn = document.getElementById('tag-toggle-btn');
  tagBtn.setAttribute('aria-pressed', String(cap.tag));
  const tagText = document.getElementById('tag-toggle-text');
  if (tagText) tagText.textContent = cap.tag ? 'TAG = 1' : 'TAG = 0';

  document.getElementById('meta-label').textContent = state.fmtId === 'cc128'
    ? (state.cc128MemXor ? 'HI (XOR)' : 'HI (RAW)')
    : 'HI';
  document.getElementById('addr-label').textContent = state.fmtId === 'cc128m' ? 'LO (TBI+VA)' : 'LO';

  const metaDisplay = (state.fmtId === 'cc128' && state.cc128MemXor) ? cap.metaMem : cap.metaRaw;
  const metaInput = document.getElementById('meta-input');
  const addrInput = document.getElementById('addr-input');
  if (document.activeElement !== metaInput) {
    metaInput.value = fmtHex(metaDisplay, fmt.hexDigits);
    metaInput.removeAttribute('aria-invalid');
  }
  if (document.activeElement !== addrInput) {
    addrInput.value = fmtHex(cap.addr, fmt.hexDigits);
    addrInput.removeAttribute('aria-invalid');
  }

  renderStatusBar(cap, state);
  renderBitRibbon(cap, state, renderAll);
  renderRepDiagram(cap, state, sliderAnchor);
  renderInspector(cap, state, renderAll);
  if (!document.getElementById('panel-builder').hasAttribute('hidden')) renderBuilder(state);
  if (!document.getElementById('panel-diff').hasAttribute('hidden')) renderDiff(cap, state);
}

function applyPreset(name) {
  const preset = buildPreset(state.fmtId, name, state.lvbits);
  state.metaRaw = preset.metaRaw;
  state.addr = preset.addr;
  state.tag = preset.tag;
  const presetSel = document.getElementById('preset-select');
  if (presetSel) presetSel.value = name;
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
    if (tabId === 'tab-builder') renderBuilder(state);
    else if (tabId === 'tab-diff') renderDiff(currentCap(), state);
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
  const toggleBtn = document.getElementById('theme-toggle');
  const isDark = () => meta.content !== 'light';
  const syncBtn = () => {
    if (!toggleBtn) return;
    const dark = isDark();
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
    if (window.innerWidth <= 960) setMobilePane('decode');
  };

  document.querySelectorAll('.fmt-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      state.fmtId = btn.dataset.fmt;
      applyPreset('stack');
      const inf = makeInfiniteCap(state.fmtId, state.lvbits);
      state.refMetaRaw = inf.metaRaw;
      state.refAddr = 0n;
      renderAll();
    });
  });

  document.getElementById('preset-select')?.addEventListener('change', e => applyPreset(e.target.value));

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

  document.getElementById('meta-input').addEventListener('input', e => {
    const fmt = FORMATS[state.fmtId];
    const parsed = parseNumInput(e.target.value);
    e.target.toggleAttribute('aria-invalid', parsed === null);
    if (parsed === null) return;
    const v = parsed & fmt.metaMask;
    state.metaRaw = (state.fmtId === 'cc128' && state.cc128MemXor) ? (v ^ CC128_MEM_XOR_MASK) : v;
    renderAll();
  });

  document.getElementById('addr-input').addEventListener('input', e => {
    const fmt = FORMATS[state.fmtId];
    const parsed = parseNumInput(e.target.value);
    e.target.toggleAttribute('aria-invalid', parsed === null);
    if (parsed === null) return;
    state.addr = parsed & fmt.addrMask;
    renderAll();
  });

  const cursorSlider = document.getElementById('cursor-slider');
  const startSliderAnchor = () => {
    const cap = currentCap();
    if (cap.bounds.malformed) return;
    const fmt = FORMATS[state.fmtId];
    sliderAnchor = {
      repMin: cap.bounds.repMin,
      span: cap.bounds.repSpan > 0n ? cap.bounds.repSpan : fmt.maxTop,
      base: cap.bounds.base,
      top: cap.bounds.top,
    };
  };
  const clearSliderAnchor = () => {
    if (!sliderAnchor) return;
    sliderAnchor = null;
    renderAll();
  };
  cursorSlider.addEventListener('pointerdown', startSliderAnchor);
  cursorSlider.addEventListener('keydown', () => { if (!sliderAnchor) startSliderAnchor(); });
  cursorSlider.addEventListener('pointerup', clearSliderAnchor);
  cursorSlider.addEventListener('change', clearSliderAnchor);
  cursorSlider.addEventListener('blur', clearSliderAnchor);
  cursorSlider.addEventListener('input', e => {
    if (!sliderAnchor) startSliderAnchor();
    if (!sliderAnchor) return;
    const fmt = FORMATS[state.fmtId];
    const pos = BigInt(e.target.value);
    state.addr = (sliderAnchor.repMin + (sliderAnchor.span * pos) / 1000n) & fmt.addrMask;
    renderAll();
  });

  document.getElementById('copy-gdb-btn').addEventListener('click', () => {
    const cap = currentCap();
    const fmt = FORMATS[state.fmtId];
    const txt = `${fmtHex(cap.addr, fmt.hexDigits)} [${permSummaryString(cap, state.lvbits)},${fmtHex(cap.bounds.base, 0)}-${fmtHex(cap.bounds.top, 0)}] (tag=${cap.tag ? 1 : 0}, ${cap.meta.otypeName})`;
    navigator.clipboard?.writeText(txt);
    const btn = document.getElementById('copy-gdb-btn');
    btn.textContent = 'Copied!';
    announce('Copied formatted capability string');
    setTimeout(() => { btn.textContent = 'Copy'; }, 1200);
  });

  document.getElementById('copy-hex-btn').addEventListener('click', () => {
    const cap = currentCap();
    const fmt = FORMATS[state.fmtId];
    const m = (state.fmtId === 'cc128' && state.cc128MemXor) ? cap.metaMem : cap.metaRaw;
    const txt = `${fmtHex(m, fmt.hexDigits)}_${fmtHex(cap.addr, fmt.hexDigits).slice(2)}`;
    navigator.clipboard?.writeText(txt);
    const btn = document.getElementById('copy-hex-btn');
    btn.textContent = 'Copied!';
    announce('Copied raw capability hex');
    setTimeout(() => { btn.textContent = 'Hex'; }, 1200);
  });

  ['bld-base', 'bld-len'].forEach(id => document.getElementById(id).addEventListener('input', () => renderBuilder(state)));
  document.getElementById('bld-apply-exact').addEventListener('click', () => {
    const fmt = FORMATS[state.fmtId];
    const parsedBase = parseNumInput(document.getElementById('bld-base').value);
    const parsedLen = parseNumInput(document.getElementById('bld-len').value);
    if (parsedBase === null || parsedLen === null) return;
    const base = parsedBase & fmt.addrMask;
    const enc = computeBoundsEncoding(state.fmtId, base, parsedLen, state.lvbits);
    state.addr = base;
    state.metaRaw = replaceBoundsBits(state.fmtId, state.metaRaw, enc.boundsBits);
    if (!enc.exact) state.tag = false;
    renderAll();
  });
  document.getElementById('bld-apply-round').addEventListener('click', () => {
    const fmt = FORMATS[state.fmtId];
    const parsedBase = parseNumInput(document.getElementById('bld-base').value);
    const parsedLen = parseNumInput(document.getElementById('bld-len').value);
    if (parsedBase === null || parsedLen === null) return;
    const base = parsedBase & fmt.addrMask;
    const enc = computeBoundsEncoding(state.fmtId, base, parsedLen, state.lvbits);
    state.addr = base;
    state.metaRaw = replaceBoundsBits(state.fmtId, state.metaRaw, enc.boundsBits);
    renderAll();
  });

  const simOpEl = document.getElementById('sim-op');
  const simArgWrap = document.getElementById('sim-arg-wrap');
  const simArgLabel = document.getElementById('sim-arg-label');
  const simArgEl = document.getElementById('sim-arg');
  simOpEl.addEventListener('change', () => {
    const op = simOpEl.value;
    simArgWrap.classList.toggle('hidden', op === 'SENTRY');
    simArgEl.removeAttribute('aria-invalid');
    if (op === 'CADDI') { simArgLabel.textContent = 'Immediate'; simArgEl.value = '0x100'; }
    else if (op === 'SCADDR') { simArgLabel.textContent = 'Target Addr'; simArgEl.value = '0x80000000'; }
    else if (op === 'SCBNDS' || op === 'SCBNDSR') { simArgLabel.textContent = 'Length'; simArgEl.value = '0x1000'; }
    else if (op === 'ACPERM') { simArgLabel.textContent = 'Perms Mask'; simArgEl.value = '0x40023'; }
    else if (op === 'SCMODE') { simArgLabel.textContent = 'Mode (0/1)'; simArgEl.value = '1'; }
  });

  document.getElementById('sim-exec-btn').addEventListener('click', () => {
    const op = simOpEl.value;
    const val = op === 'SENTRY' ? 0n : parseNumInput(simArgEl.value);
    simArgEl.toggleAttribute('aria-invalid', val === null);
    if (val === null) return;
    const params = op === 'CADDI' ? { imm: val }
      : op === 'SCADDR' ? { addr: val }
      : (op === 'SCBNDS' || op === 'SCBNDSR') ? { length: val }
      : op === 'ACPERM' ? { mask: val }
      : op === 'SCMODE' ? { mode: Number(val) }
      : {};
    const cur = currentCap();
    const res = simulateInstruction(cur, op, params, state.lvbits);
    state.metaRaw = res.next.metaRaw;
    state.addr = res.next.addr;
    state.tag = res.next.tag;
    const cmd = op === 'SENTRY' ? 'SENTRY' : `${op} ${simArgEl.value.trim()}`;
    state.simLog.unshift({
      cmd,
      tag: res.next.tag,
      detagged: Boolean(res.detaggedReason),
      notes: res.notes,
      metaXor: res.metaXorDiff,
      addrXor: res.addrXorDiff,
      hexDigits: FORMATS[state.fmtId].hexDigits,
    });
    announce(`${cmd}: TAG=${res.next.tag ? 1 : 0}. ${res.notes.join('. ')}`);
    renderSimTrace(state);
    renderAll();
  });

  document.getElementById('sim-reset-btn').addEventListener('click', () => applyPreset('infinite'));
  document.getElementById('sim-clear-log-btn').addEventListener('click', () => {
    state.simLog = [];
    renderSimTrace(state);
  });

  document.getElementById('diff-snapshot-btn').addEventListener('click', () => {
    state.refMetaRaw = state.metaRaw;
    state.refAddr = state.addr;
    renderDiff(currentCap(), state);
  });
  document.getElementById('diff-ref-meta').addEventListener('input', e => {
    const parsed = parseNumInput(e.target.value);
    e.target.toggleAttribute('aria-invalid', parsed === null);
    if (parsed === null) return;
    state.refMetaRaw = parsed & FORMATS[state.fmtId].metaMask;
    renderDiff(currentCap(), state);
  });
  document.getElementById('diff-ref-addr').addEventListener('input', e => {
    const parsed = parseNumInput(e.target.value);
    e.target.toggleAttribute('aria-invalid', parsed === null);
    if (parsed === null) return;
    state.refAddr = parsed & FORMATS[state.fmtId].addrMask;
    renderDiff(currentCap(), state);
  });

  document.getElementById('dump-input').addEventListener('input', () => renderBatchDump(state, inspectDumpCap));
  document.getElementById('dump-sample-btn').addEventListener('click', () => {
    const inf = makeInfiniteCap(state.fmtId, state.lvbits);
    const fmt = FORMATS[state.fmtId];
    const f = fmt.fields;
    const mk = (base, len, addr, perms, seal = false, tag = true) => {
      const enc = computeBoundsEncoding(state.fmtId, base, len, state.lvbits);
      let m = replaceBoundsBits(state.fmtId, inf.metaRaw, enc.boundsBits);
      if (state.fmtId === 'rv64y') { m = setBits(m, f.AP.hi, f.AP.lo, BigInt(perms)); if (seal) m = setBits(m, f.OTYPE.hi, f.OTYPE.lo, OTYPES.rv64y.SENTRY); }
      else if (state.fmtId === 'rv32y') { m = setBits(m, f.AP_M.hi, f.AP_M.lo, BigInt(perms)); if (seal) m = setBits(m, f.OTYPE.hi, f.OTYPE.lo, OTYPES.rv32y.SENTRY); }
      else if (state.fmtId === 'cc128m') { m = setBits(m, f.ALL_PERMS.hi, f.ALL_PERMS.lo, BigInt(perms)); if (seal) m = setBits(m, f.OTYPE.hi, f.OTYPE.lo, OTYPES.cc128m.SENTRY); }
      else { if (seal) m = setBits(m, f.OTYPE.hi, f.OTYPE.lo, OTYPES.cc128.SENTRY); if (state.cc128MemXor) m ^= CC128_MEM_XOR_MASK; }
      return `${fmtHex(m, fmt.hexDigits)} ${fmtHex(addr, fmt.hexDigits)} tag=${tag ? 1 : 0}`;
    };
    const is32 = state.fmtId === 'rv32y';
    const isM = state.fmtId === 'cc128m';
    const lines = [
      `${isM ? 'c30' : 'cra'}   ${mk(is32 ? 0x80000000n : 0x80001000n, 0x4000n, is32 ? 0x80000120n : 0x80001120n, isM ? 0x2c043 : (is32 ? 0x0a : 0x6d), true, true)}`,
      `csp   ${mk(is32 ? 0x7fffe000n : 0x3fffffe000n, 0x2000n, is32 ? 0x7fffff00n : 0x3ffffffe80n, isM ? 0x37041 : (is32 ? 0x1e : 0xe7), false, true)}`,
      `${isM ? 'c0' : 'ca0'}   ${mk(0x10000003n, 0x12345n, isM ? 0x4200000010000003n : 0x10000003n, isM ? 0x36041 : (is32 ? 0x05 : 0x06), false, true)}`,
      `${isM ? 'c1' : 'ca1'}   ${fmtHex(0n, fmt.hexDigits)} ${fmtHex(0n, fmt.hexDigits)} tag=0`,
    ];
    document.getElementById('dump-input').value = lines.join('\n');
    renderBatchDump(state, inspectDumpCap);
  });
}

async function boot() {
  wireThemeToggle();
  wireSplitters();
  wireSecondaryTabs();
  wireMobileTabs();
  try {
    await initWasm();
  } catch (err) {
    const banner = document.getElementById('wasm-error-banner');
    if (banner) {
      banner.textContent = `WebAssembly failed to initialize (${err.message}). Serve this directory over HTTP (e.g. "make dev").`;
      banner.classList.remove('hidden');
    }
    const badge = document.getElementById('engine-badge');
    if (badge) badge.textContent = 'WASM · load error';
    throw err;
  }
  wireControls();
  const initInf = makeInfiniteCap('rv64y', state.lvbits);
  state.refMetaRaw = initInf.metaRaw;
  state.refAddr = 0n;
  applyPreset('stack');
  document.getElementById('dump-sample-btn').click();
}

boot();
