// DOM and SVG rendering functions for the capability workbench.

import {
  bitLength,
  escapeHtml,
  fmtBytes,
  fmtHex,
  formatCapText,
  getBits,
  parseNumInput,
  permSummaryString,
  setBits,
  setFieldError,
} from './format.js';
import {
  RV64Y_PERMS,
  getBitFields,
  getHexFieldMap,
} from './formats.js';
import {
  CC128_PERM_BITS,
  CC128M_PERM_BITS,
  FORMATS,
  OTYPES,
  RV32Y_AP_TABLE,
  RVY_PERM_BITS,
  computeBoundsEncoding,
  decodeCapability,
  decodeRv32yApM,
  legalizePerms,
  setLevel,
  setMode,
  setOtype,
  setSwPerms,
  togglePerm,
} from './wasm.js';

export function renderRegBar(cap, state) {
  const fmt = FORMATS[state.fmtId];
  const metaDisplay = (state.fmtId === 'cc128' && state.cc128MemXor) ? cap.metaMem : cap.metaRaw;
  const hiHex = metaDisplay.toString(16).padStart(fmt.hexDigits, '0');
  const loHex = cap.addr.toString(16).padStart(fmt.hexDigits, '0');
  const canonical = `0x${hiHex}_${loHex}`;

  const badge = document.getElementById('cap-hex-badge');
  if (badge) badge.classList.toggle('hidden', !(state.fmtId === 'cc128' && state.cc128MemXor));

  const overlay = document.getElementById('cap-hex-overlay');
  if (overlay) {
    const nibMap = getHexFieldMap(state.fmtId, cap.bounds.ef, state.lvbits);
    const hiHtml = Array.from(hiHex).map((ch, i) => {
      const m = nibMap[i] || { cls: 'fld-res', fieldIds: [] };
      return `<span class="hex-nib ${m.cls}" data-fields="${m.fieldIds.join(' ')}">${ch}</span>`;
    }).join('');
    let loHtml;
    if (fmt.flagBits > 0) {
      const tbiDigits = fmt.flagBits / 4;
      loHtml = `<span class="cap-hex-tbi" title="TBI flags (addr[${fmt.xlen - 1}:${fmt.xlen - fmt.flagBits}])">${loHex.slice(0, tbiDigits)}</span><span class="cap-hex-lo">${loHex.slice(tbiDigits)}</span>`;
    } else {
      loHtml = `<span class="cap-hex-lo">${loHex}</span>`;
    }
    overlay.innerHTML = `<span class="cap-hex-sep">0x</span>${hiHtml}<span class="cap-hex-sep">_</span>${loHtml}`;
  }

  const hexInput = document.getElementById('cap-hex-input');
  const hexWrap = document.getElementById('cap-hex-wrap');
  if (hexInput && document.activeElement !== hexInput) {
    hexInput.value = canonical;
    hexInput.removeAttribute('aria-invalid');
    hexWrap?.classList.remove('is-raw');
  } else if (hexInput && hexWrap) {
    const isExact = hexInput.value === canonical;
    hexWrap.classList.toggle('is-raw', !isExact);
  }

  const textVal = document.getElementById('cap-text-val');
  if (textVal) textVal.textContent = formatCapText(cap, state.lvbits);
}

export function renderStatusBar(cap, state) {
  const b = cap.bounds;
  const items = [];
  const item = (txt, tone = '') => {
    const dotColor = tone === 'ok' ? 'var(--ok)'
      : tone === 'warn' ? 'var(--warn)'
      : tone === 'err' ? 'var(--err)'
      : tone === 'accent' ? 'var(--accent)'
      : 'var(--ink-muted)';
    const cls = tone ? `tele-${tone}` : '';
    return `<span class="tele-item"><span class="tele-dot" style="background:${dotColor}"></span><span class="${cls}">${txt}</span></span>`;
  };

  if (b.malformed) items.push(item('malformed bounds', 'err'));
  else if (b.nonCanonicalInfinite) items.push(item('non-canonical infinite (E=63)', 'warn'));
  else if (b.isInfinite) items.push(item('infinite', 'accent'));
  else if (b.inBounds) items.push(item('in-bounds', 'ok'));
  else items.push(item('oob (rep)', 'warn'));

  if (cap.meta.permsValid === false) items.push(item('illegal perms', 'err'));
  if (cap.fmtId === 'cc128m' && cap.meta.flags !== 0) {
    items.push(item(`TBI 0x${cap.meta.flags.toString(16).padStart(2, '0')}`, 'accent'));
  }
  if (cap.meta.hasReservedSet) items.push(item('res ≠ 0', 'err'));
  items.push(`<span class="tele-item muted">E=${b.E} · gran=${fmtBytes(b.granularity)}</span>`);
  document.getElementById('status-bar').innerHTML = items.join('');
}

export function renderBitRibbon(cap, state, onChange) {
  const fmt = FORMATS[state.fmtId];
  const fields = getBitFields(state.fmtId, cap.bounds.ef, state.lvbits);
  const container = document.getElementById('bit-ribbon');
  const rows = fmt.xlen === 64 ? [[63, 32], [31, 0]] : [[31, 0]];

  if (state.selectedFieldId && !fields.some(f => f.id === state.selectedFieldId && f.hi > f.lo)) {
    state.selectedFieldId = null;
  }

  const prevFocus = document.activeElement;
  const restoreBit = prevFocus?.classList?.contains('bit-btn') ? prevFocus.dataset.bit : null;
  const restoreFld = prevFocus?.classList?.contains('fld-hdr') ? prevFocus.dataset.fieldId : null;
  const restoreSeg = prevFocus?.classList?.contains('fld-hdr') ? prevFocus.dataset.segHi : null;

  let html = '<div class="bit-rows">';
  for (const [rowHi, rowLo] of rows) {
    html += '<div class="bit-row">';
    for (const f of fields) {
      const segHi = Math.min(f.hi, rowHi);
      const segLo = Math.max(f.lo, rowLo);
      if (segHi < segLo) continue;
      const segWidth = segHi - segLo + 1;
      const fieldWidth = f.hi - f.lo + 1;
      const val = getBits(cap.metaRaw, f.hi, f.lo);
      const valHex = `0x${val.toString(16)}`;
      const isSingleField = fieldWidth === 1;
      const isSelected = state.selectedFieldId === f.id;
      const labelTxt = segWidth === 1 ? (f.shortName || f.name) : f.name;
      const idxHtml = segWidth === 1
        ? `<div class="fld-idx single"><span>${segHi}</span></div>`
        : `<div class="fld-idx"><span>${segHi}</span><span>${segLo}</span></div>`;

      const hdrAria = isSingleField
        ? `aria-label="Flip bit ${f.hi} ${escapeHtml(f.name)}, value ${val}"`
        : `aria-expanded="${isSelected ? 'true' : 'false'}" aria-controls="field-editor" aria-label="Edit ${escapeHtml(f.name)} bits ${f.hi} to ${f.lo}, value ${valHex}"`;

      let hdrContent;
      if (segWidth >= 3) {
        hdrContent = `<span class="fld-name">${escapeHtml(labelTxt)}</span><span class="fld-val">${valHex}</span>`;
      } else if (segWidth === 2) {
        hdrContent = `<span class="fld-name">${escapeHtml(labelTxt)}</span><span class="fld-val-mobile">${valHex}</span>`;
      } else {
        hdrContent = `<span class="fld-name">${escapeHtml(labelTxt)}</span><span class="fld-val-mobile">${val.toString(16)}</span>`;
      }

      let bitsHtml = '';
      for (let bit = segHi; bit >= segLo; bit--) {
        const bitVal = Number((cap.metaRaw >> BigInt(bit)) & 1n);
        bitsHtml += `<button type="button" class="bit-btn ${bitVal ? 'bit-1' : 'bit-0'}" data-bit="${bit}" data-field-id="${f.id}" data-fname="${escapeHtml(f.name)}" data-fdesc="${escapeHtml(f.desc)}" data-fval="${valHex}" data-frange="[${f.hi}:${f.lo}]" aria-pressed="${bitVal ? 'true' : 'false'}" aria-label="Bit ${bit} of ${escapeHtml(f.name)}, value ${bitVal}">${bitVal}</button>`;
      }

      html += `
        <div class="fld-box ${f.cls}" data-field-id="${f.id}" data-width="${segWidth}" data-targets="${f.targets.join(' ')}" data-fname="${escapeHtml(f.name)}" data-fdesc="${escapeHtml(f.desc)}" data-fval="${valHex}" data-frange="[${f.hi}:${f.lo}]" style="flex: ${segWidth} 1 ${segWidth * 20}px">
          ${idxHtml}
          <div class="fld-frame">
            <button type="button" class="fld-hdr ${segWidth <= 2 ? 'narrow' : ''} ${isSelected ? 'is-selected' : ''}" data-field-id="${f.id}" data-seg-hi="${segHi}" data-single="${isSingleField ? '1' : '0'}" data-bit="${f.lo}" ${hdrAria}>
              ${hdrContent}
            </button>
            <div class="fld-bits">${bitsHtml}</div>
          </div>
        </div>`;
    }
    html += '</div>';
  }
  html += '</div>';
  container.innerHTML = html;

  container.querySelectorAll('.fld-hdr').forEach(btn => {
    btn.addEventListener('click', () => {
      if (btn.dataset.single === '1') {
        state.metaRaw ^= (1n << BigInt(btn.dataset.bit));
        onChange();
        return;
      }
      const fid = btn.dataset.fieldId;
      state.selectedFieldId = state.selectedFieldId === fid ? null : fid;
      renderFieldEditor(cap, state, onChange);
      container.querySelectorAll('.fld-hdr').forEach(h => {
        if (h.dataset.single === '1') return;
        const sel = h.dataset.fieldId === state.selectedFieldId;
        h.classList.toggle('is-selected', sel);
        h.setAttribute('aria-expanded', String(sel));
      });
      if (state.selectedFieldId) {
        document.getElementById('fld-ed-hex')?.focus({ preventScroll: true });
      }
    });
  });

  container.querySelectorAll('.bit-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      state.metaRaw ^= (1n << BigInt(btn.dataset.bit));
      onChange();
    });
  });

  if (restoreBit !== null) {
    container.querySelector(`.bit-btn[data-bit="${restoreBit}"]`)?.focus({ preventScroll: true });
  } else if (restoreFld !== null) {
    container.querySelector(`.fld-hdr[data-field-id="${restoreFld}"][data-seg-hi="${restoreSeg}"]`)?.focus({ preventScroll: true });
  }

  renderFieldEditor(cap, state, onChange);
}

export function renderFieldEditor(cap, state, onChange) {
  const ed = document.getElementById('field-editor');
  if (!ed) return;
  if (!state.selectedFieldId) {
    delete ed.dataset.fieldId;
    ed.classList.add('hidden');
    ed.innerHTML = '';
    return;
  }
  const fields = getBitFields(state.fmtId, cap.bounds.ef, state.lvbits);
  const f = fields.find(x => x.id === state.selectedFieldId && x.hi > x.lo);
  if (!f) {
    state.selectedFieldId = null;
    delete ed.dataset.fieldId;
    ed.classList.add('hidden');
    ed.innerHTML = '';
    return;
  }

  const width = f.hi - f.lo + 1;
  const maxVal = (1n << BigInt(width)) - 1n;
  const curVal = getBits(cap.metaRaw, f.hi, f.lo);
  const titleText = `${f.name} (bits ${f.hi}:${f.lo}) = 0x${curVal.toString(16)}`;
  const sameField = ed.dataset.fieldId === f.id && ed.querySelector('#fld-ed-hex');

  if (sameField) {
    const titleEl = ed.querySelector('.fld-ed-title');
    if (titleEl) titleEl.textContent = titleText;
    const descEl = ed.querySelector('.fld-ed-desc');
    if (descEl) descEl.textContent = ` · ${f.desc}`;
    const hexEl = document.getElementById('fld-ed-hex');
    if (hexEl && document.activeElement !== hexEl) {
      hexEl.value = `0x${curVal.toString(16)}`;
      setFieldError(hexEl, document.getElementById('fld-ed-error'), null);
    }
    ed.querySelectorAll('.fld-ed-bit button').forEach(btn => {
      const bit = Number(btn.dataset.bit);
      const bitVal = Number((cap.metaRaw >> BigInt(bit)) & 1n);
      btn.textContent = String(bitVal);
      btn.setAttribute('aria-pressed', bitVal ? 'true' : 'false');
      btn.setAttribute('aria-label', `Bit ${bit} of ${f.name}, value ${bitVal}`);
    });
    ed.dataset.curVal = curVal.toString();
    ed.dataset.maxVal = maxVal.toString();
    return;
  }

  let bitsHtml = '';
  for (let bit = f.hi; bit >= f.lo; bit--) {
    const bitVal = Number((cap.metaRaw >> BigInt(bit)) & 1n);
    bitsHtml += `
      <div class="fld-ed-bit">
        <button type="button" data-bit="${bit}" aria-pressed="${bitVal ? 'true' : 'false'}" aria-label="Bit ${bit} of ${escapeHtml(f.name)}, value ${bitVal}">${bitVal}</button>
        <span>${bit}</span>
      </div>`;
  }

  ed.dataset.fieldId = f.id;
  ed.dataset.curVal = curVal.toString();
  ed.dataset.maxVal = maxVal.toString();
  ed.classList.remove('hidden');
  ed.innerHTML = `
    <div class="fld-ed-hdr">
      <div>
        <span class="fld-ed-title">${escapeHtml(titleText)}</span>
        <span class="fld-ed-desc"> · ${escapeHtml(f.desc)}</span>
      </div>
      <div class="fld-ed-actions">
        <span class="fld-ed-hint meta-desktop">Enter to apply · Esc to close</span>
        <button type="button" id="fld-ed-close" class="btn btn-sm">Close</button>
      </div>
    </div>
    <form id="fld-ed-form" class="fld-ed-form">
      <button type="button" id="fld-ed-dec" class="btn fld-ed-step" aria-label="Decrement field value">−</button>
      <label for="fld-ed-hex" class="visually-hidden">Field value in hex or decimal</label>
      <input id="fld-ed-hex" type="text" value="0x${curVal.toString(16)}" spellcheck="false" autocomplete="off" />
      <button type="button" id="fld-ed-inc" class="btn fld-ed-step" aria-label="Increment field value">+</button>
    </form>
    <div id="fld-ed-error" class="inline-error hidden" role="alert"></div>
    <div class="fld-ed-bits" role="group" aria-label="Individual bits for ${escapeHtml(f.name)}">${bitsHtml}</div>
  `;

  const closeEditor = () => {
    const prevId = state.selectedFieldId;
    state.selectedFieldId = null;
    delete ed.dataset.fieldId;
    ed.classList.add('hidden');
    ed.innerHTML = '';
    document.querySelectorAll('#bit-ribbon .fld-hdr').forEach(h => {
      if (h.dataset.single === '1') return;
      h.classList.remove('is-selected');
      h.setAttribute('aria-expanded', 'false');
    });
    document.querySelector(`#bit-ribbon .fld-hdr[data-field-id="${prevId}"]`)?.focus({ preventScroll: true });
  };

  document.getElementById('fld-ed-close').addEventListener('click', closeEditor);
  ed.onkeydown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closeEditor();
    }
  };

  const applyFieldVal = (next) => {
    const activeMax = BigInt(ed.dataset.maxVal || maxVal.toString());
    const masked = next & activeMax;
    state.metaRaw = setBits(state.metaRaw, f.hi, f.lo, masked);
    onChange();
  };

  const stepFieldVal = (delta) => {
    const activeCur = BigInt(ed.dataset.curVal || '0');
    applyFieldVal(activeCur + delta);
  };

  document.getElementById('fld-ed-dec').addEventListener('click', () => stepFieldVal(-1n));
  document.getElementById('fld-ed-inc').addEventListener('click', () => stepFieldVal(1n));

  const hexEl = document.getElementById('fld-ed-hex');
  const errEl = document.getElementById('fld-ed-error');
  const formEl = document.getElementById('fld-ed-form');
  hexEl.addEventListener('input', () => {
    const parsed = parseNumInput(hexEl.value);
    if (parsed === null) {
      setFieldError(hexEl, errEl, 'Enter a valid hex or decimal value (e.g. 0x5 or 5).');
      return;
    }
    setFieldError(hexEl, errEl, null);
    applyFieldVal(parsed);
  });
  hexEl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      if (e.isComposing || e.keyCode === 229) return;
      formEl.requestSubmit();
    }
  });
  formEl.addEventListener('submit', (e) => {
    e.preventDefault();
    const parsed = parseNumInput(hexEl.value);
    if (parsed === null) {
      setFieldError(hexEl, errEl, 'Enter a valid hex or decimal value (e.g. 0x5 or 5).');
      return;
    }
    setFieldError(hexEl, errEl, null);
    applyFieldVal(parsed);
  });

  ed.querySelectorAll('.fld-ed-bit button').forEach(btn => {
    btn.addEventListener('click', () => {
      state.metaRaw ^= (1n << BigInt(btn.dataset.bit));
      onChange();
    });
  });
}

export function getRulerLayout(svg) {
  const w = svg?.clientWidth || (typeof window !== 'undefined' ? window.innerWidth : 860);
  if (w > 0 && w < 520) {
    return { viewW: Math.max(320, Math.round(w)), x0: 22, barW: Math.max(276, Math.round(w) - 44), capW: 18, compact: true };
  }
  return { viewW: 860, x0: 42, barW: 776, capW: 32, compact: false };
}

function fmtAxisHex(val, maxTop) {
  if (val === maxTop) return maxTop === (1n << 32n) ? '2^32' : '2^64';
  if (val === 0n) return '0x0';
  return '0x' + val.toString(16);
}

function fmtTickOffset(off) {
  if (off === 0n) return '+0x0';
  if (off >= (1n << 28n)) return `+${fmtBytes(off)}`;
  return `+0x${off.toString(16)}`;
}

function fmtTickAxis(val, span, maxTop) {
  if (val === maxTop) return maxTop === (1n << 32n) ? '2^32' : '2^64';
  if (val === 0n) return '0x0';
  if (span >= (1n << 32n)) return fmtBytes(val);
  return '0x' + val.toString(16);
}

function fracOf(num, den) {
  if (den <= 0n) return 0;
  return Number((num * 10000n) / den) / 10000;
}

export function renderRepDiagram(cap, state, sliderAnchor) {
  const fmt = FORMATS[state.fmtId];
  const b = cap.bounds;
  const effAddr = b.boundsAddr ?? cap.addr;
  const svg = document.getElementById('rep-svg');
  const geomEl = document.getElementById('geom-summary');
  const zoom = state.boundsZoom === 'bounds' ? 'bounds' : 'region';
  const { viewW, x0, barW, capW, compact } = getRulerLayout(svg);

  const legendEl = document.querySelector('#pane-bounds .ruler-legend');
  if (b.malformed) {
    legendEl?.classList.add('hidden');
    svg.setAttribute('viewBox', `0 0 ${viewW} 80`);
    svg.setAttribute('aria-valuetext', 'Malformed bounds');
    geomEl.textContent = 'malformed bounds';
    svg.innerHTML = `<rect x="12" y="20" width="${viewW - 24}" height="40" rx="2" fill="var(--err-soft)" stroke="var(--err)" stroke-dasharray="5 4"/>
      <text x="${viewW / 2}" y="44" text-anchor="middle" fill="var(--err)" font-size="11.5" font-weight="600" class="mono">Malformed bounds — region undefined</text>`;
    return;
  }
  legendEl?.classList.remove('hidden');

  const refMin = sliderAnchor ? sliderAnchor.repMin : b.repMin;
  const span = sliderAnchor ? sliderAnchor.span : (b.repSpan > 0n ? b.repSpan : fmt.maxTop);
  const refMax = refMin + span;
  const dispBase = sliderAnchor ? sliderAnchor.base : b.base;
  const dispTop = sliderAnchor ? sliderAnchor.top : b.top;
  const dispLen = dispTop >= dispBase ? (dispTop - dispBase) : 0n;
  const gran = sliderAnchor ? sliderAnchor.granularity : b.granularity;
  const isRep = effAddr >= refMin && effAddr < refMax;
  const inBounds = effAddr >= dispBase && effAddr < dispTop;
  const relPct = Number((dispLen * 1000n) / span) / 10;

  geomEl.textContent = `rep ${fmtBytes(span)} · bounds ${fmtBytes(dispLen)} (${relPct.toFixed(1)}%)`;

  const offset = effAddr - dispBase;
  const offSign = offset >= 0n ? '+' : '-';
  const offAbs = offset >= 0n ? offset : -offset;
  const statusWord = !isRep ? 'unrepresentable' : (inBounds ? 'in bounds' : 'OOB representable');
  svg.setAttribute('aria-valuemin', '0');
  svg.setAttribute('aria-valuemax', '1000');
  svg.setAttribute('aria-valuenow', String(Math.max(0, Math.min(1000, Math.round(fracOf(effAddr - refMin, span) * 1000)))));
  svg.setAttribute('aria-valuetext', `${fmtHex(effAddr, fmt.hexDigits)}, offset ${offSign}0x${offAbs.toString(16)}, ${statusWord}`);

  const xEnd = x0 + barW;
  const cursorColor = !isRep ? 'var(--err)' : (inBounds ? 'var(--ok)' : 'var(--warn)');

  const defs = `
    <defs>
      <pattern id="oob-hatch" width="7" height="7" patternTransform="rotate(-45)" patternUnits="userSpaceOnUse">
        <line x1="0" y1="0" x2="0" y2="7" stroke="var(--accent)" stroke-width="1.2" opacity="0.28"/>
      </pattern>
      <pattern id="unrep-hatch" width="6" height="6" patternTransform="rotate(45)" patternUnits="userSpaceOnUse">
        <line x1="0" y1="0" x2="0" y2="6" stroke="var(--err)" stroke-width="1.2" opacity="0.34"/>
        <line x1="0" y1="0" x2="6" y2="0" stroke="var(--err)" stroke-width="1.2" opacity="0.20"/>
      </pattern>
    </defs>`;

  const parts = [defs];
  const barY = 46;
  const barH = compact ? 28 : 26;
  const fontTick = compact ? 9.5 : 10;
  const fontMeta = compact ? 10 : 10.5;

  if (zoom === 'region') {
    const regX = (val) => {
      const r = Math.max(-0.04, Math.min(1.04, fracOf(val - refMin, span)));
      return x0 + r * barW;
    };
    const bx = regX(dispBase);
    const tx = regX(dispTop);
    const bw = Math.max(2, tx - bx);
    const ax = regX(effAddr);
    const tickCount = compact ? 2 : 4;

    let ticksHtml = '';
    for (let i = 0; i <= tickCount; i++) {
      const val = refMin + (span * BigInt(i)) / BigInt(tickCount);
      const tickX = x0 + (i / tickCount) * barW;
      const anchor = i === 0 ? 'start' : (i === tickCount ? 'end' : 'middle');
      ticksHtml += `
        <line x1="${tickX.toFixed(1)}" y1="${barY + barH}" x2="${tickX.toFixed(1)}" y2="${barY + barH + 5}" stroke="var(--rule-strong)"/>
        <text x="${tickX.toFixed(1)}" y="${barY + barH + 16}" text-anchor="${anchor}" fill="var(--ink-muted)" font-size="${fontTick}" class="mono">${fmtTickAxis(val, span, fmt.maxTop)}</text>`;
    }

    const bTxt = `base ${fmtAxisHex(dispBase, fmt.maxTop)}`;
    const tTxt = `top ${fmtAxisHex(dispTop, fmt.maxTop)}`;
    const charW = compact ? 5.6 : 6.0;
    const bEst = bTxt.length * charW;
    const tEst = tTxt.length * charW;
    let bLabelX = Math.max(x0, Math.min(xEnd - bEst, bx));
    let tLabelX = Math.max(x0, Math.min(xEnd - tEst, tx - tEst));
    const btSameLine = !compact && (tLabelX - (bLabelX + bEst)) >= 12;
    if (!btSameLine) {
      bLabelX = Math.max(x0, Math.min(xEnd - Math.max(bEst, tEst), bx));
      tLabelX = bLabelX;
    }

    const hdrLeft = compact ? 'Representable' : 'Representable region';
    const hdrRight = compact ? fmtBytes(span) : `${fmtAxisHex(refMin, fmt.maxTop)} .. ${fmtAxisHex(refMax, fmt.maxTop)}`;
    const pillTxt = compact
      ? `${fmtAxisHex(effAddr, fmt.maxTop)} (${!isRep ? 'unrep' : (inBounds ? 'in' : 'OOB')})`
      : `a = ${fmtAxisHex(effAddr, fmt.maxTop)} (${!isRep ? 'unrep' : (inBounds ? 'in bounds' : 'OOB')})`;
    const pw = Math.max(106, pillTxt.length * (compact ? 5.9 : 6.2) + 12);
    const px = Math.max(x0, Math.min(xEnd - pw, ax - pw / 2));

    parts.push(`
      <text x="${x0}" y="13" fill="var(--ink-muted)" font-size="${fontMeta}" font-family="var(--font-sans)" font-weight="500">${hdrLeft}</text>
      <text x="${xEnd}" y="13" text-anchor="end" fill="var(--ink-muted)" font-size="${fontTick}" class="mono">${hdrRight}</text>
      <rect x="${x0 - capW - 2}" y="${barY}" width="${capW}" height="${barH}" fill="url(#unrep-hatch)" stroke="color-mix(in srgb, var(--err) 55%, var(--rule))" stroke-width="1"/>
      <rect x="${xEnd + 2}" y="${barY}" width="${capW}" height="${barH}" fill="url(#unrep-hatch)" stroke="color-mix(in srgb, var(--err) 55%, var(--rule))" stroke-width="1"/>
      <g data-drag-level="region">
        <rect x="${x0}" y="${barY}" width="${barW}" height="${barH}" fill="var(--well)" stroke="var(--rule-strong)" stroke-width="1"/>
        <rect x="${x0}" y="${barY}" width="${barW}" height="${barH}" fill="url(#oob-hatch)"/>
        <rect x="${bx.toFixed(1)}" y="${barY}" width="${bw.toFixed(1)}" height="${barH}" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="1.5"/>
        <rect x="${x0 - capW - 2}" y="${barY - 6}" width="${barW + (capW + 2) * 2}" height="${barH + 12}" fill="transparent"/>
      </g>
      ${ticksHtml}
      <text x="${bLabelX.toFixed(1)}" y="${barY + barH + 31}" fill="var(--accent)" font-size="${fontTick}" class="mono">${bTxt}</text>
      <text x="${tLabelX.toFixed(1)}" y="${barY + barH + (btSameLine ? 31 : 44)}" fill="var(--accent)" font-size="${fontTick}" class="mono">${tTxt}</text>
      <line x1="${ax.toFixed(1)}" y1="${barY - 3}" x2="${ax.toFixed(1)}" y2="${barY + barH + 3}" stroke="${cursorColor}" stroke-width="2" pointer-events="none"/>
      <polygon points="${(ax - 4.5).toFixed(1)},${barY - 8} ${(ax + 4.5).toFixed(1)},${barY - 8} ${ax.toFixed(1)},${barY - 1}" fill="${cursorColor}" pointer-events="none"/>
      <rect x="${px.toFixed(1)}" y="${barY - 26}" width="${pw.toFixed(1)}" height="17" rx="2" fill="var(--chrome)" stroke="${cursorColor}" stroke-width="1" pointer-events="none"/>
      <text x="${(px + pw / 2).toFixed(1)}" y="${barY - 14}" text-anchor="middle" fill="${cursorColor}" font-size="${fontTick}" font-weight="600" class="mono" pointer-events="none">${pillTxt}</text>
    `);

    const viewH = btSameLine ? barY + barH + 40 : barY + barH + 54;
    svg.setAttribute('viewBox', `0 0 ${viewW} ${viewH}`);
    svg.innerHTML = parts.join('');
    return;
  }

  // Bounds view: zoomed into [base, top) with granule ticks
  const hdrText = compact
    ? `${fmtBytes(dispLen)} · gran ${fmtBytes(gran)}`
    : `[${fmtAxisHex(dispBase, fmt.maxTop)}, ${fmtAxisHex(dispTop, fmt.maxTop)}) · ${fmtBytes(dispLen)} · gran ${fmtBytes(gran)}`;
  parts.push(`
    <text x="${x0}" y="13" fill="var(--ink-muted)" font-size="${fontMeta}" font-family="var(--font-sans)" font-weight="500">Bounds</text>
    <text x="${xEnd}" y="13" text-anchor="end" fill="var(--ink-2)" font-size="${fontTick}" class="mono">${hdrText}</text>
  `);

  if (dispLen === 0n) {
    parts.push(`
      <rect x="${x0}" y="${barY}" width="${barW}" height="${barH}" fill="var(--well)" stroke="var(--rule-strong)" stroke-width="1"/>
      <line x1="${(x0 + barW / 2).toFixed(1)}" y1="${barY - 2}" x2="${(x0 + barW / 2).toFixed(1)}" y2="${barY + barH + 2}" stroke="var(--accent)" stroke-width="2"/>
      <text x="${(x0 + barW / 2).toFixed(1)}" y="${barY + barH / 2 + 4}" text-anchor="middle" fill="var(--ink-muted)" font-size="${fontTick}" class="mono">zero-length bounds</text>
    `);
  } else {
    const maxTicks = compact ? 4n : (dispLen >= (1n << 24n) ? 8n : 10n);
    let step = gran > 0n ? gran : 1n;
    while (dispLen / step > maxTicks) step *= 2n;
    const minorStep = gran > 0n ? gran : 1n;
    const drawMinor = dispLen / minorStep <= (compact ? 32n : 64n) && minorStep < step;
    const needEndTick = dispLen % step !== 0n;
    const minEndGap = compact ? 48 : 58;

    let ticksHtml = '';
    if (drawMinor) {
      for (let off = minorStep; off < dispLen; off += minorStep) {
        const tickX = x0 + fracOf(off, dispLen) * barW;
        ticksHtml += `<line x1="${tickX.toFixed(1)}" y1="${barY + barH}" x2="${tickX.toFixed(1)}" y2="${barY + barH + 3}" stroke="var(--rule)"/>`;
      }
    }
    for (let off = 0n; off <= dispLen; off += step) {
      const tickX = x0 + fracOf(off, dispLen) * barW;
      const anchor = off === 0n ? 'start' : (off === dispLen ? 'end' : 'middle');
      const skipLabel = needEndTick && off > 0n && (xEnd - tickX) < minEndGap;
      ticksHtml += `<line x1="${tickX.toFixed(1)}" y1="${barY + barH}" x2="${tickX.toFixed(1)}" y2="${barY + barH + 6}" stroke="var(--rule-strong)"/>`;
      if (!skipLabel) {
        ticksHtml += `<text x="${tickX.toFixed(1)}" y="${barY + barH + 17}" text-anchor="${anchor}" fill="var(--ink-muted)" font-size="${fontTick}" class="mono">${fmtTickOffset(off)}</text>`;
      }
    }
    if (needEndTick) {
      ticksHtml += `
        <line x1="${xEnd}" y1="${barY + barH}" x2="${xEnd}" y2="${barY + barH + 6}" stroke="var(--rule-strong)"/>
        <text x="${xEnd}" y="${barY + barH + 17}" text-anchor="end" fill="var(--ink-muted)" font-size="${fontTick}" class="mono">${fmtTickOffset(dispLen)}</text>`;
    }

    parts.push(`
      <g data-drag-level="bounds">
        <rect x="${x0}" y="${barY}" width="${barW}" height="${barH}" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="1.5"/>
        <rect x="${x0}" y="${barY - 6}" width="${barW}" height="${barH + 12}" fill="transparent"/>
      </g>
      ${ticksHtml}
    `);

    if (inBounds) {
      const ax = x0 + fracOf(effAddr - dispBase, dispLen) * barW;
      const pillTxt = compact
        ? `${fmtAxisHex(effAddr, fmt.maxTop)} (${fmtTickOffset(effAddr - dispBase)})`
        : `a = ${fmtAxisHex(effAddr, fmt.maxTop)} (${fmtTickOffset(effAddr - dispBase)})`;
      const pw = Math.max(118, pillTxt.length * (compact ? 5.9 : 6.2) + 12);
      const px = Math.max(x0, Math.min(xEnd - pw, ax - pw / 2));
      parts.push(`
        <line x1="${ax.toFixed(1)}" y1="${barY - 3}" x2="${ax.toFixed(1)}" y2="${barY + barH + 3}" stroke="${cursorColor}" stroke-width="2" pointer-events="none"/>
        <polygon points="${(ax - 5).toFixed(1)},${barY - 8} ${(ax + 5).toFixed(1)},${barY - 8} ${ax.toFixed(1)},${barY - 1}" fill="${cursorColor}" pointer-events="none"/>
        <rect x="${px.toFixed(1)}" y="${barY - 26}" width="${pw.toFixed(1)}" height="17" rx="2" fill="var(--chrome)" stroke="${cursorColor}" stroke-width="1" pointer-events="none"/>
        <text x="${(px + pw / 2).toFixed(1)}" y="${barY - 14}" text-anchor="middle" fill="var(--ink)" font-size="${fontTick}" font-weight="600" class="mono" pointer-events="none">${pillTxt}</text>
      `);
    } else {
      const isLeft = effAddr < dispBase;
      const badgeTxt = isLeft
        ? `← below base (${offSign}0x${offAbs.toString(16)})`
        : `past top (${offSign}0x${offAbs.toString(16)}) →`;
      const bw = Math.max(132, badgeTxt.length * 6.0 + 14);
      const bx = isLeft ? x0 + 6 : xEnd - bw - 6;
      parts.push(`
        <rect x="${bx.toFixed(1)}" y="${barY + (barH - 18) / 2}" width="${bw.toFixed(1)}" height="18" rx="2" fill="var(--chrome)" stroke="${cursorColor}" stroke-width="1" pointer-events="none"/>
        <text x="${(bx + bw / 2).toFixed(1)}" y="${barY + (barH - 18) / 2 + 12.5}" text-anchor="middle" fill="${cursorColor}" font-size="${fontTick}" font-weight="600" class="mono" pointer-events="none">${badgeTxt}</text>
      `);
    }
  }

  const viewH = barY + barH + 28;
  svg.setAttribute('viewBox', `0 0 ${viewW} ${viewH}`);
  svg.innerHTML = parts.join('');
}

function rvyPermUnmet(cap, key, lv) {
  const bit = RVY_PERM_BITS[key];
  const req = cap.meta.hwperms | (lv && cap.meta.gl ? RVY_PERM_BITS.G : 0) | bit;
  const legal = legalizePerms(cap.fmtId, cap.metaRaw, cap.addr, cap.tag, lv, req);
  return (legal & bit) === 0;
}

export function renderInspector(cap, state, onChange) {
  const fmt = FORMATS[state.fmtId];
  const b = cap.bounds;
  const row = (linkKey, label, val, sub = '') =>
    `<tr data-link-key="${linkKey}"><th>${label}</th><td>${val}${sub ? `<span class="ledger-sub">${sub}</span>` : ''}</td></tr>`;

  document.getElementById('decoded-grid').innerHTML = [
    row('base', 'Base (b)', fmtHex(b.base, fmt.hexDigits)),
    row('top', 'Top (t)', fmtHex(b.top, fmt.hexDigits)),
    row('length', 'Length (t − b)', fmtHex(b.length, 0), fmtBytes(b.length)),
    row('offset', 'Offset (a − b)', (b.offset < 0n ? '-' : '') + fmtHex(b.offset < 0n ? -b.offset : b.offset, 0), `${b.offset.toString()} B`),
    row('rep', 'Repr. min', fmtHex(b.repMin, fmt.hexDigits)),
    row('rep', 'Repr. max', fmtHex(b.repMax, fmt.hexDigits)),
  ].join('');

  const mini = (linkKey, k, v) =>
    `<div class="math-cell" data-link-key="${linkKey}"><span class="math-k">${k}</span><div class="math-v">${v}</div></div>`;

  const f = fmt.fields;
  let modeCellHtml = '';
  let typeCellHtml = '';

  if (state.fmtId === 'rv64y') {
    const modeBit = BigInt(f.MODE.lo);
    const nextModeMeta = state.metaRaw ^ (1n << modeBit);
    const nextValid = decodeCapability('rv64y', nextModeMeta, state.addr, state.tag, { lvbits: state.lvbits }).meta.permsValid;
    const isInvalidMode = cap.meta.mode === 1 && !cap.meta.perms.X;
    const warnToggle = !isInvalidMode && cap.meta.permsValid !== false && !nextValid;
    const cls = isInvalidMode ? 'is-invalid' : (warnToggle ? 'warn-toggle' : '');
    const tagHtml = isInvalidMode
      ? '<span class="math-tag math-tag-err">invalid (X=0)</span>'
      : (warnToggle
        ? '<span class="math-tag math-tag-warn">⚠ invalid if P=1</span>'
        : '<span class="math-tag math-tag-hint">⇄</span>');
    const title = isInvalidMode
      ? 'P=1 with X=0 is an illegal RV64Y encoding. Click to reset to Cap Mode (P=0).'
      : (warnToggle
        ? 'Warning: X=0, so toggling to Int Mode (P=1) produces an illegal AP/P encoding.'
        : 'Click to toggle Pointer Mode (P=0 Cap / P=1 Int)');
    modeCellHtml = `
      <div class="math-cell math-cell-edit" data-link-key="mode">
        <button type="button" id="math-mode-btn" class="math-btn ${cls}" title="${title}">
          <span class="math-k-row"><span class="math-k">Mode</span>${tagHtml}</span>
          <span class="math-v">${escapeHtml(cap.meta.modeName)}</span>
        </button>
      </div>`;
    typeCellHtml = `
      <div class="math-cell math-cell-edit" data-link-key="type">
        <button type="button" id="math-type-btn" class="math-btn" title="Click to toggle Sentry (CT=0 Unsealed / CT=1 Sentry)">
          <span class="math-k-row"><span class="math-k">Type / sealed</span><span class="math-tag math-tag-hint">⇄</span></span>
          <span class="math-v">${escapeHtml(cap.meta.otypeName)}</span>
        </button>
      </div>`;
  } else if (state.fmtId === 'rv32y') {
    const canToggleMode = Boolean(cap.meta.perms.X);
    modeCellHtml = `
      <div class="math-cell math-cell-edit" data-link-key="mode">
        <button type="button" id="math-mode-btn" class="math-btn" ${canToggleMode ? '' : 'disabled'} title="${canToggleMode ? 'Click to toggle Pointer Mode (P=0 Cap / P=1 Int)' : 'Mode bit P only applies to executable (Q1) capabilities in RV32Y'}">
          <span class="math-k-row"><span class="math-k">Mode</span>${canToggleMode ? '<span class="math-tag math-tag-hint">⇄</span>' : ''}</span>
          <span class="math-v">${escapeHtml(cap.meta.modeName)}</span>
        </button>
      </div>`;
    typeCellHtml = `
      <div class="math-cell math-cell-edit" data-link-key="type">
        <button type="button" id="math-type-btn" class="math-btn" title="Click to toggle Sentry (CT=0 Unsealed / CT=1 Sentry)">
          <span class="math-k-row"><span class="math-k">Type / sealed</span><span class="math-tag math-tag-hint">⇄</span></span>
          <span class="math-v">${escapeHtml(cap.meta.otypeName)}</span>
        </button>
      </div>`;
  } else if (state.fmtId === 'cc128m') {
    const ot = OTYPES.cc128m;
    modeCellHtml = `
      <div class="math-cell math-cell-edit" data-link-key="mode">
        <button type="button" id="math-mode-btn" class="math-btn" title="Click to toggle Morello Executive (1) / Restricted (0)">
          <span class="math-k-row"><span class="math-k">Mode</span><span class="math-tag math-tag-hint">⇄</span></span>
          <span class="math-v">${escapeHtml(cap.meta.modeName)}</span>
        </button>
      </div>`;
    const known = [ot.UNSEALED, ot.SENTRY, ot.LOAD_PAIR_BRANCH, ot.LOAD_BRANCH];
    const customOt = !known.includes(cap.meta.otype) ? `<option value="${cap.meta.otype}" selected>Sealed (0x${cap.meta.otype.toString(16)})</option>` : '';
    typeCellHtml = `
      <div class="math-cell" data-link-key="type">
        <label for="math-type-sel" class="math-k">Type / sealed</label>
        <select id="math-type-sel" class="math-select">
          <option value="${ot.UNSEALED}" ${cap.meta.otype === ot.UNSEALED ? 'selected' : ''}>0: Unsealed</option>
          <option value="${ot.SENTRY}" ${cap.meta.otype === ot.SENTRY ? 'selected' : ''}>1: RB (Sentry)</option>
          <option value="${ot.LOAD_PAIR_BRANCH}" ${cap.meta.otype === ot.LOAD_PAIR_BRANCH ? 'selected' : ''}>2: LPB</option>
          <option value="${ot.LOAD_BRANCH}" ${cap.meta.otype === ot.LOAD_BRANCH ? 'selected' : ''}>3: LB</option>
          ${customOt}
        </select>
      </div>`;
  } else {
    const ot = OTYPES.cc128;
    modeCellHtml = `
      <div class="math-cell math-cell-edit" data-link-key="mode">
        <button type="button" id="math-mode-btn" class="math-btn" title="Click to toggle CC128 Flags / Mode bit">
          <span class="math-k-row"><span class="math-k">Mode</span><span class="math-tag math-tag-hint">⇄</span></span>
          <span class="math-v">${escapeHtml(cap.meta.modeName)}</span>
        </button>
      </div>`;
    const known = [ot.UNSEALED, ot.SENTRY, ot.INDIRECT_PAIR, ot.INDIRECT_SENTRY];
    const customCc128 = !known.includes(cap.meta.otype) ? `<option value="${cap.meta.otype}" selected>${escapeHtml(cap.meta.otypeName)}</option>` : '';
    typeCellHtml = `
      <div class="math-cell" data-link-key="type">
        <label for="math-type-sel" class="math-k">Type / sealed</label>
        <select id="math-type-sel" class="math-select">
          <option value="${ot.UNSEALED}" ${cap.meta.otype === ot.UNSEALED ? 'selected' : ''}>Unsealed (-1)</option>
          <option value="${ot.SENTRY}" ${cap.meta.otype === ot.SENTRY ? 'selected' : ''}>Sentry (-2)</option>
          <option value="${ot.INDIRECT_PAIR}" ${cap.meta.otype === ot.INDIRECT_PAIR ? 'selected' : ''}>Indirect Pair (-3)</option>
          <option value="${ot.INDIRECT_SENTRY}" ${cap.meta.otype === ot.INDIRECT_SENTRY ? 'selected' : ''}>Indirect Sentry (-4)</option>
          ${customCc128}
        </select>
      </div>`;
  }

  document.getElementById('math-grid').innerHTML = [
    mini('exp', 'Exponent E', `${b.E} (EF=${b.ef})`),
    mini('gran', 'Granularity', `2^${b.alignBits} (${fmtBytes(b.granularity)})`),
    mini('bt', `B / T (MW=${fmt.mw})`, `0x${b.B.toString(16)} / 0x${b.T.toString(16)}`),
    mini('rep', 'A / R', `0x${b.A.toString(16)} / 0x${b.R.toString(16)}`),
    mini('bt', 'c_b / c_t', `${b.cb >= 0 ? '+' : ''}${b.cb} / ${b.ct >= 0 ? '+' : ''}${b.ct}`),
    mini('exp', 'LCout / LMSB', `${b.lCout} / ${b.lMsb}`),
    modeCellHtml,
    typeCellHtml,
  ].join('');

  document.getElementById('math-mode-btn')?.addEventListener('click', () => {
    const lv = state.lvbits ? 1 : 0;
    if (state.fmtId === 'rv64y') state.metaRaw ^= (1n << BigInt(f.MODE.lo));
    else if (state.fmtId === 'rv32y') {
      if (cap.meta.perms.X) state.metaRaw = setMode('rv32y', state.metaRaw, state.addr, state.tag, lv, cap.meta.mode ? 0 : 1).cap.metaRaw;
    } else if (state.fmtId === 'cc128m') {
      state.metaRaw = setMode('cc128m', state.metaRaw, state.addr, state.tag, lv, cap.meta.mode ? 0 : 1).cap.metaRaw;
    } else {
      state.metaRaw = setMode('cc128', state.metaRaw, state.addr, state.tag, lv, cap.meta.mode ? 0 : 1).cap.metaRaw;
    }
    onChange();
  });
  document.getElementById('math-type-btn')?.addEventListener('click', () => {
    const lv = state.lvbits ? 1 : 0;
    const ot = OTYPES[state.fmtId];
    const nextOt = cap.meta.sealed ? ot.UNSEALED : ot.SENTRY;
    state.metaRaw = setOtype(state.fmtId, state.metaRaw, state.addr, state.tag, lv, nextOt, false).cap.metaRaw;
    onChange();
  });
  document.getElementById('math-type-sel')?.addEventListener('change', e => {
    const lv = state.lvbits ? 1 : 0;
    state.metaRaw = setOtype(state.fmtId, state.metaRaw, state.addr, state.tag, lv, Number(e.target.value), false).cap.metaRaw;
    onChange();
  });

  const permsEl = document.getElementById('perms-panel');
  const prevFocusEl = document.activeElement;
  const prevFocusKey = (prevFocusEl && permsEl.contains(prevFocusEl) && prevFocusEl.dataset?.permKey)
    ? prevFocusEl.dataset.permKey
    : null;
  const bindPermHint = (defaultText, inputEl, invalidMsg) => {
    const hintEl = document.getElementById('perm-hint');
    if (!hintEl) return;
    hintEl.classList.remove('is-err');
    hintEl.textContent = defaultText;
    permsEl.querySelectorAll('.perm-chip').forEach(btn => {
      const show = () => {
        if (hintEl.classList.contains('is-err')) return;
        if (btn.dataset.desc) hintEl.textContent = btn.dataset.desc;
      };
      const reset = () => {
        if (hintEl.classList.contains('is-err')) return;
        hintEl.textContent = defaultText;
      };
      btn.addEventListener('mouseenter', show);
      btn.addEventListener('focus', show);
      btn.addEventListener('mouseleave', reset);
      btn.addEventListener('blur', reset);
    });
    if (inputEl) {
      inputEl.addEventListener('input', () => {
        const parsed = parseNumInput(inputEl.value);
        const bad = parsed === null;
        inputEl.setAttribute('aria-invalid', String(bad));
        hintEl.classList.toggle('is-err', bad);
        hintEl.textContent = bad ? invalidMsg : defaultText;
      });
    }
  };

  if (state.fmtId === 'rv64y' || state.fmtId === 'rv32y') {
    const is64 = state.fmtId === 'rv64y';
    const lv = state.lvbits ? 1 : 0;
    const permOrder = lv ? ['R', 'W', 'X', 'C', 'LM', 'ASR', 'LG', 'SL'] : ['R', 'W', 'X', 'C', 'LM', 'ASR'];
    const permMeta = Object.fromEntries(RV64Y_PERMS.map(p => [p.key, p]));
    const d32 = is64 ? null : cap.meta.apDecoded;

    document.getElementById('perm-encoding-badge').textContent = is64
      ? `AP=0x${cap.meta.ap.toString(16).padStart(2, '0')} P=${cap.meta.mode}${lv ? ` G=${cap.meta.gl}` : ''} SDP=0x${cap.meta.sdp.toString(16)}`
      : `AP=0x${cap.meta.apm.toString(16).padStart(2, '0')} (Q${d32.quadrant}.${d32.field})${lv ? ` G=${cap.meta.gl}` : ''} SDP=0x${cap.meta.sdp.toString(16)}`;

    const chips = permOrder.map(k => {
      const on = Boolean(cap.meta.perms[k]);
      const depUnmet = !on && rvyPermUnmet(cap, k, lv);
      const info = permMeta[k];
      const descTxt = `${k} — ${info.desc}`;
      return `<button type="button" class="perm-chip ${depUnmet ? 'perm-dep-unmet' : ''}" data-perm-key="${k}" aria-pressed="${on ? 'true' : 'false'}" data-desc="${escapeHtml(descTxt)}" title="${escapeHtml(descTxt)}">${k}</button>`;
    }).join('');

    const glChip = lv
      ? `<span class="perm-sep" aria-hidden="true"></span><button type="button" id="rvy-gl-chip" class="perm-chip" data-perm-key="G" aria-pressed="${cap.meta.gl ? 'true' : 'false'}" data-desc="G — Global flag (Zylevels1)" title="Global flag (Zylevels1)">G</button>`
      : '';

    const sdpMax = `0x${fmt.upermsAll.toString(16)}`;
    const sdpInput = `
      <label class="perm-inline-field" for="rvy-sdp-input">
        <span>SDP</span>
        <input id="rvy-sdp-input" type="text" value="0x${cap.meta.sdp.toString(16)}" title="Software-defined permissions (0x0–${sdpMax})" spellcheck="false" autocomplete="off" />
      </label>`;

    let auxHtml = '';
    if (!is64) {
      const legalCodes = RV32Y_AP_TABLE[lv].filter(e => e.valid).map(e => e.raw);
      auxHtml = `
        <div class="perm-aux-row">
          <label for="rv32-apm-sel" class="visually-hidden">Legal RV32Y compressed AP encoding</label>
          <select id="rv32-apm-sel" title="Legal RV32Y compressed AP encoding">
            ${d32.reserved ? `<option value="${cap.meta.apm}" selected disabled>0x${cap.meta.apm.toString(16).padStart(2, '0')} — ${escapeHtml(d32.label)}</option>` : ''}
            ${legalCodes.map(code => {
              const info = decodeRv32yApM(code, lv);
              return `<option value="${code}" ${code === cap.meta.apm ? 'selected' : ''}>0x${code.toString(16).padStart(2, '0')} (Q${info.quadrant}.${info.field}) — ${escapeHtml(info.label)}</option>`;
            }).join('')}
          </select>
        </div>`;
    }

    const alertHtml = cap.meta.permsValid === false
      ? `<div class="alert-box">Illegal AP/P encoding — architectural permissions decode to NONE. Toggle any permission to legalize via <span class="mono">${is64 ? 'cc128r' : 'cc64r'}_legalize_permissions</span>.</div>`
      : '';

    permsEl.innerHTML = `${alertHtml}<div class="perm-chip-row">${chips}${glChip}${sdpInput}</div>${auxHtml}<div id="perm-hint" class="perm-hint"></div>`;

    const defaultHint = lv
      ? 'Dashed chips require prerequisite permissions (checked via C legalize_permissions)'
      : 'lvbits=0: LG, SL, G reserved · dashed chips require prerequisite permissions';
    const sdpEl = document.getElementById('rvy-sdp-input');
    bindPermHint(defaultHint, sdpEl, `Enter a valid hex or decimal SDP value (0x0–${sdpMax}).`);

    permsEl.querySelectorAll('.perm-chip[data-perm-key]').forEach(btn => {
      if (btn.id === 'rvy-gl-chip') return;
      btn.addEventListener('click', () => {
        const k = btn.dataset.permKey;
        const on = Boolean(cap.meta.perms[k]);
        state.metaRaw = togglePerm(state.fmtId, state.metaRaw, state.addr, state.tag, lv, RVY_PERM_BITS[k], !on).cap.metaRaw;
        onChange();
      });
    });

    document.getElementById('rvy-gl-chip')?.addEventListener('click', () => {
      state.metaRaw = setLevel(state.fmtId, state.metaRaw, state.addr, state.tag, lv, cap.meta.gl ? 0 : 1).cap.metaRaw;
      onChange();
    });

    sdpEl?.addEventListener('change', e => {
      const parsed = parseNumInput(e.target.value);
      if (parsed === null) return;
      state.metaRaw = setSwPerms(state.fmtId, state.metaRaw, state.addr, state.tag, lv, Number(parsed & BigInt(FORMATS[state.fmtId].upermsAll))).cap.metaRaw;
      onChange();
    });

    document.getElementById('rv32-apm-sel')?.addEventListener('change', e => {
      state.metaRaw = setBits(state.metaRaw, f.AP_M.hi, f.AP_M.lo, BigInt(e.target.value));
      onChange();
    });
  } else if (state.fmtId === 'cc128m') {
    document.getElementById('perm-encoding-badge').textContent = `PERMS=0x${cap.meta.permsMask.toString(16).padStart(5, '0')} OT=0x${cap.meta.otype.toString(16)} TBI=0x${cap.meta.flags.toString(16).padStart(2, '0')}`;
    const chipHtml = (p) => {
      const on = Boolean(cap.meta.perms[p.key]);
      return `<button type="button" class="perm-chip" data-perm-key="${p.key}" data-mask="${p.mask}" aria-pressed="${on ? 'true' : 'false'}" data-desc="${escapeHtml(`${p.key} — ${p.name} (bit ${p.bit})`)}" title="${escapeHtml(p.name)}">${p.key}</button>`;
    };
    const hw = CC128M_PERM_BITS.filter(p => !p.key.startsWith('U') && p.key !== 'Exec' && p.key !== 'G');
    const usr = CC128M_PERM_BITS.filter(p => p.key.startsWith('U'));
    const mode = CC128M_PERM_BITS.filter(p => p.key === 'Exec' || p.key === 'G');

    permsEl.innerHTML = `
      <div class="perm-chip-row">
        ${hw.map(chipHtml).join('')}
        <span class="perm-sep" aria-hidden="true"></span>
        ${usr.map(chipHtml).join('')}
        <span class="perm-sep" aria-hidden="true"></span>
        ${mode.map(chipHtml).join('')}
        <label class="perm-inline-field" for="morello-tbi-input">
          <span>TBI</span>
          <input id="morello-tbi-input" type="text" value="0x${cap.meta.flags.toString(16).padStart(2, '0')}" title="TBI flags (addr[${fmt.xlen - 1}:${fmt.xlen - fmt.flagBits}])" spellcheck="false" autocomplete="off" />
        </label>
      </div>
      <div id="perm-hint" class="perm-hint"></div>`;
    const tbiEl = document.getElementById('morello-tbi-input');
    bindPermHint('Tap or hover a permission chip for its Morello bit name', tbiEl, 'Enter a valid hex or decimal TBI byte (0x00–0xff).');

    permsEl.querySelectorAll('.perm-chip[data-mask]').forEach(btn => {
      btn.addEventListener('click', () => {
        const mask = Number(btn.dataset.mask);
        const on = btn.getAttribute('aria-pressed') === 'true';
        state.metaRaw = togglePerm('cc128m', state.metaRaw, state.addr, state.tag, 1, mask, !on).cap.metaRaw;
        onChange();
      });
    });
    tbiEl?.addEventListener('change', e => {
      const parsed = parseNumInput(e.target.value);
      if (parsed === null) return;
      const shift = BigInt(fmt.xlen - fmt.flagBits);
      const tbiMask = (1n << BigInt(fmt.flagBits)) - 1n;
      state.addr = ((parsed & tbiMask) << shift) | (state.addr & fmt.cursorMask);
      onChange();
    });
  } else {
    document.getElementById('perm-encoding-badge').textContent = `HW=0x${cap.meta.hwperms.toString(16).padStart(3, '0')} U=0x${cap.meta.uperms.toString(16)} OT=0x${cap.meta.otype.toString(16)}`;
    permsEl.innerHTML = `
      <div class="perm-chip-row">
        ${CC128_PERM_BITS.map(p => {
          const on = Boolean(cap.meta.perms[p.key]);
          return `<button type="button" class="perm-chip" data-perm-key="${p.key}" data-mask="${p.mask}" aria-pressed="${on ? 'true' : 'false'}" data-desc="${escapeHtml(`${p.key} — ${p.name} (bit ${p.bit})`)}" title="${escapeHtml(p.name)}">${p.key}</button>`;
        }).join('')}
        <label class="perm-inline-field" for="cc128-up-input">
          <span>U</span>
          <input id="cc128-up-input" type="text" value="0x${cap.meta.uperms.toString(16)}" title="User permissions (0x0–0x${fmt.upermsAll.toString(16)})" spellcheck="false" autocomplete="off" />
        </label>
      </div>
      <div id="perm-hint" class="perm-hint"></div>`;
    const upEl = document.getElementById('cc128-up-input');
    bindPermHint('Tap or hover a permission chip for its CHERI-128 bit name', upEl, `Enter a valid hex or decimal U value (0x0–0x${fmt.upermsAll.toString(16)}).`);

    permsEl.querySelectorAll('.perm-chip[data-mask]').forEach(btn => {
      btn.addEventListener('click', () => {
        const mask = Number(btn.dataset.mask);
        const on = btn.getAttribute('aria-pressed') === 'true';
        state.metaRaw = togglePerm('cc128', state.metaRaw, state.addr, state.tag, 1, mask, !on).cap.metaRaw;
        onChange();
      });
    });
    upEl?.addEventListener('change', e => {
      const parsed = parseNumInput(e.target.value);
      if (parsed === null) return;
      state.metaRaw = setSwPerms('cc128', state.metaRaw, state.addr, state.tag, 1, Number(parsed & BigInt(FORMATS.cc128.upermsAll))).cap.metaRaw;
      onChange();
    });
  }

  if (prevFocusKey) {
    permsEl.querySelector(`.perm-chip[data-perm-key="${prevFocusKey}"]`)?.focus({ preventScroll: true });
  }
}

export function renderBuilder(state) {
  const fmt = FORMATS[state.fmtId];
  const baseEl = document.getElementById('bld-base');
  const lenEl = document.getElementById('bld-len');
  const errEl = document.getElementById('bld-error');
  const resultsEl = document.getElementById('bld-results');
  const exactBtn = document.getElementById('bld-apply-exact');
  const roundBtn = document.getElementById('bld-apply-round');
  const parsedBase = parseNumInput(baseEl.value);
  const parsedLen = parseNumInput(lenEl.value);
  const baseErr = parsedBase === null ? 'Invalid base address (use hex, decimal, or 4K/1M suffix).' : null;
  const lenErr = parsedLen === null || parsedLen < 0n ? 'Invalid length (must be non-negative hex, decimal, or 4K/1M suffix).' : null;
  setFieldError(baseEl, null, baseErr);
  setFieldError(lenEl, null, lenErr);
  const errMsg = [baseErr, lenErr].filter(Boolean).join(' ');
  if (errEl) {
    errEl.textContent = errMsg;
    errEl.classList.toggle('hidden', !errMsg);
  }
  resultsEl?.classList.toggle('is-stale', Boolean(errMsg));
  if (exactBtn) exactBtn.disabled = Boolean(errMsg);
  if (roundBtn) roundBtn.disabled = Boolean(errMsg);
  if (errMsg) return;
  const reqBase = parsedBase & fmt.addrMask;
  const reqLen = parsedLen;
  const enc = computeBoundsEncoding(state.fmtId, reqBase, reqLen, state.lvbits);

  const stat = (label, val, sub, colorVar = '--ink') =>
    `<div class="stat-cell">
      <span class="micro-label">${label}</span>
      <div class="stat-val" style="color:var(${colorVar})">${val}</div>
      <div class="stat-sub">${sub}</div>
    </div>`;

  document.getElementById('bld-results').innerHTML = [
    stat('Encoding Precision', enc.exact ? 'EXACT' : 'ROUNDED', `E=${enc.E} (EF=${enc.ef}) · align 2^${enc.alignBits}`, enc.exact ? '--ok' : '--warn'),
    stat('Rounded Bounds', fmtHex(enc.roundedBase, 8), `Top: ${fmtHex(enc.roundedTop, 8)}`),
    stat('Padding Overhead', `+${fmtBytes(enc.padBefore)} below`, `+${fmtBytes(enc.padAfter)} above (tot ${fmtBytes(enc.roundedLen)})`),
    stat('CRRL / CRAM', `CRRL: ${fmtHex(enc.crrl, 0)}`, `CRAM: ${fmtHex(enc.cram, fmt.hexDigits)}`),
  ].join('');

  const svg = document.getElementById('sweep-svg');
  const maxPow = fmt.xlen - 1;
  const pts = [];
  for (let p = 0; p <= maxPow; p++) {
    const l = 1n << BigInt(p);
    const r = computeBoundsEncoding(state.fmtId, 0n, l, state.lvbits);
    pts.push({ p, alignBits: r.alignBits });
  }
  const padL = 54, padR = 20, padT = 18, padB = 30;
  const w = 820 - padL - padR, h = 175 - padT - padB;
  const xOf = (p) => padL + (p / maxPow) * w;
  const yOf = (ab) => padT + h - (ab / maxPow) * h;

  const poly = pts.map(pt => `${xOf(pt.p).toFixed(1)},${yOf(pt.alignBits).toFixed(1)}`).join(' ');
  const curPow = reqLen > 0n ? Math.min(maxPow, bitLength(reqLen) - 1) : 0;
  const cx = xOf(curPow), cy = yOf(enc.alignBits);

  document.getElementById('sweep-caption').textContent = `req ~2^${curPow} → align 2^${enc.alignBits} (${fmtBytes(enc.granularity)})`;

  const ticks = state.fmtId === 'rv32y' ? [0, 8, 12, 16, 20, 24, 31] : [0, 12, 20, 30, 40, 50, 63];
  svg.innerHTML = `
    <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + h}" stroke="var(--rule-strong)"/>
    <line x1="${padL}" y1="${padT + h}" x2="${padL + w}" y2="${padT + h}" stroke="var(--rule-strong)"/>
    ${ticks.map(t => `
      <line x1="${xOf(t)}" y1="${padT}" x2="${xOf(t)}" y2="${padT + h}" stroke="var(--rule)" stroke-dasharray="2 3"/>
      <text x="${xOf(t)}" y="${padT + h + 16}" text-anchor="middle" fill="var(--ink-muted)" font-size="11.5" class="mono">2^${t}</text>
    `).join('')}
    <text x="12" y="${padT + h / 2}" text-anchor="middle" fill="var(--ink-muted)" font-size="11" class="mono" transform="rotate(-90 12 ${padT + h / 2})">Align 2^k</text>
    <polyline points="${poly}" fill="none" stroke="var(--accent)" stroke-width="2"/>
    <circle cx="${cx}" cy="${cy}" r="4.5" fill="var(--ink)" stroke="var(--surface)" stroke-width="2"/>
    <text x="${Math.min(730, cx + 10)}" y="${Math.max(26, cy - 8)}" fill="var(--ink)" font-size="11.5" font-weight="600" class="mono">2^${enc.alignBits}</text>
  `;
}

export function renderSimQuickChips(commands, onRun) {
  const row = document.getElementById('sim-quick-chips');
  if (!row) return;
  row.innerHTML = commands.map((c, i) =>
    `<button type="button" class="sim-quick-chip" data-idx="${i}" title="Run: ${escapeHtml(c.cmd)}">${escapeHtml(c.label)}</button>`
  ).join('');
  row.querySelectorAll('.sim-quick-chip').forEach(btn => {
    btn.addEventListener('click', () => {
      const cmd = commands[Number(btn.dataset.idx)].cmd;
      onRun(cmd);
    });
  });
}

export function renderSimTrace(state, onSelectStep) {
  const tbody = document.getElementById('sim-trace');
  if (!tbody) return;
  tbody.innerHTML = state.simLog.map((entry, idx) => {
    const active = idx === state.simActiveStep;
    const showSub = Boolean(entry.tagCleared || (entry.effect && entry.effect !== 'valid'));
    const rowCls = [
      'trace-row',
      entry.tagCleared ? 'row-detag' : '',
      active ? 'row-active' : '',
      showSub ? 'has-sub' : '',
    ].filter(Boolean).join(' ');
    const subCls = [
      'trace-sub-row',
      entry.tagCleared ? 'row-detag' : '',
      active ? 'row-active' : '',
    ].filter(Boolean).join(' ');
    const tagTxt = entry.tagCleared
      ? '<span class="trace-tag-err">0 · cleared</span>'
      : (entry.tag ? '<span class="trace-tag-ok">1</span>' : '<span class="trace-tag-err">0</span>');
    const subRow = showSub
      ? `<tr class="${subCls}" data-step="${idx}"><td colspan="5">${escapeHtml(entry.effect)}</td></tr>`
      : '';
    return `
      <tr class="${rowCls}" data-step="${idx}">
        <td data-label="Step"><button type="button" class="trace-step-btn" data-step="${idx}" aria-label="Restore step ${entry.step}">#${entry.step}</button></td>
        <td data-label="Instr">${escapeHtml(entry.cmd)}</td>
        <td data-label="Addr" class="${entry.addrChanged ? 'cell-changed' : ''}">${escapeHtml(entry.addrText)}</td>
        <td data-label="Bounds" class="${entry.boundsChanged ? 'cell-changed' : ''}">${escapeHtml(entry.boundsText)}</td>
        <td data-label="Tag">${tagTxt}</td>
      </tr>${subRow}`;
  }).join('');

  tbody.querySelectorAll('tr[data-step]').forEach(tr => {
    tr.addEventListener('click', () => {
      onSelectStep(Number(tr.dataset.step));
    });
  });
}

export function renderDiff(cur, state) {
  const fmt = FORMATS[state.fmtId];
  const refMetaInput = document.getElementById('diff-ref-meta');
  const refAddrInput = document.getElementById('diff-ref-addr');
  if (document.activeElement !== refMetaInput) {
    refMetaInput.value = fmtHex(state.refMetaRaw, fmt.hexDigits);
    refMetaInput.removeAttribute('aria-invalid');
  }
  if (document.activeElement !== refAddrInput) {
    refAddrInput.value = fmtHex(state.refAddr, fmt.hexDigits);
    refAddrInput.removeAttribute('aria-invalid');
  }

  const ref = decodeCapability(state.fmtId, state.refMetaRaw, state.refAddr, true, { lvbits: state.lvbits });
  const mXor = cur.metaRaw ^ ref.metaRaw;
  const aXor = cur.addr ^ ref.addr;
  const changedBits = [];
  for (let i = fmt.xlen - 1; i >= 0; i--) {
    if ((mXor >> BigInt(i)) & 1n) changedBits.push(i);
  }

  const diffs = [];
  if (cur.bounds.base !== ref.bounds.base) diffs.push(`Base: ${fmtHex(ref.bounds.base, fmt.hexDigits)} → ${fmtHex(cur.bounds.base, fmt.hexDigits)}`);
  if (cur.bounds.top !== ref.bounds.top) diffs.push(`Top: ${fmtHex(ref.bounds.top, fmt.hexDigits)} → ${fmtHex(cur.bounds.top, fmt.hexDigits)}`);
  if (cur.addr !== ref.addr) diffs.push(`Addr: ${fmtHex(ref.addr, fmt.hexDigits)} → ${fmtHex(cur.addr, fmt.hexDigits)}`);
  if (permSummaryString(cur, state.lvbits) !== permSummaryString(ref, state.lvbits)) {
    diffs.push(`Perms: [${permSummaryString(ref, state.lvbits)}] → [${permSummaryString(cur, state.lvbits)}]`);
  }
  if (cur.meta.otypeName !== ref.meta.otypeName) diffs.push(`Type: ${ref.meta.otypeName} → ${cur.meta.otypeName}`);

  document.getElementById('diff-output').innerHTML = `
    <div class="row-between mono" style="justify-content:flex-start; gap:18px">
      <span>Metadata XOR: <strong>${fmtHex(mXor, fmt.hexDigits)}</strong> (${changedBits.length} bit${changedBits.length === 1 ? '' : 's'})</span>
      <span>Address XOR: <strong>${fmtHex(aXor, fmt.hexDigits)}</strong></span>
    </div>
    ${changedBits.length ? `<div class="mono muted">Flipped metadata bits: ${changedBits.join(', ')}</div>` : ''}
    <div class="stack-sm" style="gap:3px; padding-top:2px">
      ${diffs.length ? diffs.map(d => `<div class="mono" style="color:var(--warn)">&bull; ${escapeHtml(d)}</div>`).join('') : '<div style="color:var(--ok); font-weight:500">Semantic fields match reference capability.</div>'}
    </div>
  `;
}

export function renderBatchDump(state, onInspect) {
  const fmt = FORMATS[state.fmtId];
  const text = document.getElementById('dump-input').value;
  const lines = text.split('\n').map(l => l.trim()).filter(Boolean);
  const tbody = document.getElementById('dump-tbody');
  if (!lines.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted">Paste register lines above or click "Load sample".</td></tr>';
    return;
  }

  const rows = [];
  lines.forEach((line, idx) => {
    const hexes = line.match(/0x[0-9a-fA-F]+/g) || [];
    if (hexes.length < 2) return;
    const nameMatch = line.match(/^([a-zA-Z0-9_$.]+)/);
    const reg = nameMatch && !nameMatch[1].startsWith('0x') ? nameMatch[1] : `cap${idx}`;
    const tagMatch = line.match(/tag\s*[:=]\s*([01])/i);
    const tag = tagMatch ? tagMatch[1] === '1' : true;
    const hi = BigInt(hexes[0]);
    const lo = BigInt(hexes[1]);
    const cap = decodeCapability(state.fmtId, hi, lo, tag, {
      isMemXor: state.fmtId === 'cc128' && state.cc128MemXor,
      lvbits: state.lvbits,
    });
    rows.push({ reg, cap });
  });

  tbody.innerHTML = rows.map((r, i) => `
    <tr>
      <th scope="row" class="mono" style="font-weight:600">${escapeHtml(r.reg)}</th>
      <td data-label="Tag" class="mono" style="font-weight:600; color:${r.cap.tag ? 'var(--ok)' : 'var(--err)'}">${r.cap.tag ? '1' : '0'}</td>
      <td data-label="Address" class="mono" title="${fmtHex(r.cap.addr, fmt.hexDigits)}">${fmtHex(r.cap.addr, 0)}</td>
      <td data-label="Base .. Top" class="mono" title="${r.cap.bounds.malformed ? 'MALFORMED' : `${fmtHex(r.cap.bounds.base, fmt.hexDigits)} .. ${fmtHex(r.cap.bounds.top, fmt.hexDigits)}`}">${r.cap.bounds.malformed ? 'MALFORMED' : `${fmtHex(r.cap.bounds.base, 0)}..${fmtHex(r.cap.bounds.top, 0)}`}</td>
      <td data-label="Length" class="mono">${fmtBytes(r.cap.bounds.length)}</td>
      <td data-label="Perms" class="mono">${escapeHtml(permSummaryString(r.cap, state.lvbits))}${r.cap.meta.sealed ? ' [SEALED]' : ''}</td>
      <td data-label="Action"><button type="button" class="btn btn-sm load-dump-btn" data-idx="${i}" aria-label="Inspect ${escapeHtml(r.reg)}">Inspect</button></td>
    </tr>
  `).join('');

  tbody.querySelectorAll('.load-dump-btn').forEach(btn => {
    btn.addEventListener('click', () => onInspect(rows[Number(btn.dataset.idx)].cap));
  });
}
