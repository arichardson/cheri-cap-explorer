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
} from './format.js';
import {
  CC128_PERM_BITS,
  CC128M_PERM_BITS,
  FORMATS,
  OTYPES,
  RV32Y_AP_TABLE,
  RV64Y_PERMS,
  RVY_PERM_BITS,
  decodeRv32yApM,
  getBitFields,
  getHexFieldMap,
} from './formats.js';
import { computeBoundsEncoding, decodeCapability, setRvyPerms } from './wasm.js';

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
    if (state.fmtId === 'cc128m') {
      loHtml = `<span class="cap-hex-tbi" title="TBI flags (addr[63:56])">${loHex.slice(0, 2)}</span><span class="cap-hex-lo">${loHex.slice(2)}</span>`;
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

  let html = '<div class="bit-rows">';
  for (const [rowHi, rowLo] of rows) {
    html += '<div class="bit-row">';
    for (const f of fields) {
      const segHi = Math.min(f.hi, rowHi);
      const segLo = Math.max(f.lo, rowLo);
      if (segHi < segLo) continue;
      const segWidth = segHi - segLo + 1;
      const val = getBits(cap.metaRaw, f.hi, f.lo);
      html += '<div class="bit-grp">';
      if (segWidth >= 3) {
        html += `<div class="bit-grp-hdr">
          <span>${segHi}</span>
          <span class="bit-grp-name">${escapeHtml(f.name)}</span>
          <span>${segLo}</span>
        </div>`;
      } else {
        html += `<div class="bit-grp-hdr narrow" title="bits [${segHi}:${segLo}]"><span class="bit-grp-name">${escapeHtml(f.name)}</span></div>`;
      }
      html += '<div class="bit-cells">';
      for (let bit = segHi; bit >= segLo; bit--) {
        const bitVal = Number((cap.metaRaw >> BigInt(bit)) & 1n);
        html += `<button type="button" class="bit-cell ${f.cls} ${bitVal ? 'bit-1' : 'bit-0'}"
          data-bit="${bit}" data-fname="${escapeHtml(f.name)}" data-fdesc="${escapeHtml(f.desc)}" data-fval="0x${val.toString(16)}" data-frange="[${f.hi}:${f.lo}]"
          aria-label="Bit ${bit} of ${escapeHtml(f.name)}, value ${bitVal}">${bitVal}</button>`;
      }
      html += '</div></div>';
    }
    html += '</div>';
  }
  html += '</div>';
  container.innerHTML = html;

  const showBitInfo = (btn) => {
    document.getElementById('bit-hover-info').textContent =
      `bit ${btn.dataset.bit} · ${btn.dataset.fname}${btn.dataset.frange} = ${btn.dataset.fval} — ${btn.dataset.fdesc}`;
  };
  container.querySelectorAll('.bit-cell').forEach(btn => {
    btn.addEventListener('click', () => {
      const bit = BigInt(btn.dataset.bit);
      state.metaRaw ^= (1n << bit);
      onChange();
    });
    btn.addEventListener('mouseenter', () => showBitInfo(btn));
    btn.addEventListener('focus', () => showBitInfo(btn));
  });
}

export function renderRepDiagram(cap, state, sliderAnchor) {
  const fmt = FORMATS[state.fmtId];
  const b = cap.bounds;
  const effAddr = b.boundsAddr ?? cap.addr;
  const svg = document.getElementById('rep-svg');
  const geomEl = document.getElementById('geom-summary');
  const slider = document.getElementById('cursor-slider');
  const readout = document.getElementById('cursor-slider-readout');

  if (b.malformed) {
    geomEl.textContent = 'Malformed bounds — representable region undefined';
    svg.innerHTML = `<rect x="20" y="42" width="820" height="40" rx="2" fill="var(--err-soft)" stroke="var(--err)" stroke-dasharray="5 4"/>
      <text x="430" y="66" text-anchor="middle" fill="var(--err)" font-size="12.5" font-weight="600" class="mono">MALFORMED BOUNDS</text>`;
    slider.disabled = true;
    readout.textContent = 'N/A';
    return;
  }

  slider.disabled = false;
  const refMin = sliderAnchor ? sliderAnchor.repMin : b.repMin;
  const span = sliderAnchor ? sliderAnchor.span : (b.repSpan > 0n ? b.repSpan : fmt.maxTop);
  const refMax = refMin + span;
  const padLeft = 72, padRight = 72, barW = 716, barY = 46, barH = 32;

  const toX = (val) => {
    const rel = Number((val - refMin) * 10000n / span) / 10000;
    const clamped = Math.max(-0.08, Math.min(1.08, rel));
    return padLeft + clamped * barW;
  };

  const xBase = toX(sliderAnchor ? sliderAnchor.base : b.base);
  const xTop = toX(sliderAnchor ? sliderAnchor.top : b.top);
  const xAddr = toX(effAddr);
  const wBounds = Math.max(2, xTop - xBase);
  const isRep = effAddr >= refMin && effAddr < refMax;

  if (document.activeElement !== slider) {
    const pos = Number((effAddr - refMin) * 1000n / span);
    slider.value = Math.max(-50, Math.min(1050, pos));
  }

  const dispBase = sliderAnchor ? sliderAnchor.base : b.base;
  const dispTop = sliderAnchor ? sliderAnchor.top : b.top;
  const dispLen = dispTop >= dispBase ? (dispTop - dispBase) : 0n;
  const relPct = Number(dispLen * 1000n / span) / 10;
  geomEl.textContent = `Rep Span: ${fmtBytes(span)} · Bounds: ${fmtBytes(dispLen)} (${relPct.toFixed(1)}% of window)`;
  readout.textContent = `a = ${fmtHex(effAddr, fmt.hexDigits)} (off ${b.offset >= 0n ? '+' : ''}${b.offset.toString()})`;

  const cursorColor = !isRep ? 'var(--err)' : (b.inBounds ? 'var(--ok)' : 'var(--warn)');

  const bLabel = `B=${fmtHex(dispBase, 8)}`;
  const tLabel = `T=${fmtHex(dispTop, 8)}`;
  const estW = Math.max(bLabel.length, tLabel.length) * 7.5 + 14;
  const gap = xTop - xBase;
  let bx, bAnchor, by = barY + barH + 22;
  let tx, tAnchor, ty = barY + barH + 22;
  if (gap >= estW * 2) {
    bx = Math.max(padLeft, xBase);
    bAnchor = 'start';
    tx = Math.min(padLeft + barW, xTop);
    tAnchor = 'end';
  } else if (xBase - padLeft >= estW && (padLeft + barW) - xTop >= estW) {
    bx = xBase - 5;
    bAnchor = 'end';
    tx = xTop + 5;
    tAnchor = 'start';
  } else {
    bx = Math.max(padLeft, Math.min(padLeft + barW - estW, xBase));
    bAnchor = 'start';
    tx = Math.max(padLeft, Math.min(padLeft + barW - estW, xTop));
    tAnchor = 'start';
    ty = barY + barH + 40;
  }

  svg.innerHTML = `
    <defs>
      <pattern id="detag-hatch" width="6" height="6" patternTransform="rotate(45)" patternUnits="userSpaceOnUse">
        <line x1="0" y1="0" x2="0" y2="6" stroke="var(--err)" stroke-width="1.2" opacity="0.32"/>
      </pattern>
    </defs>
    <rect x="6" y="${barY}" width="${padLeft - 10}" height="${barH}" rx="2" fill="url(#detag-hatch)" stroke="color-mix(in srgb, var(--err) 45%, var(--rule))" stroke-width="1"/>
    <rect x="${padLeft + barW + 4}" y="${barY}" width="${padRight - 10}" height="${barH}" rx="2" fill="url(#detag-hatch)" stroke="color-mix(in srgb, var(--err) 45%, var(--rule))" stroke-width="1"/>
    <text x="${(padLeft + 2) / 2}" y="${barY + 20}" text-anchor="middle" fill="var(--err)" font-size="11" font-weight="600" class="mono">DETAG</text>
    <text x="${padLeft + barW + (padRight - 2) / 2}" y="${barY + 20}" text-anchor="middle" fill="var(--err)" font-size="11" font-weight="600" class="mono">DETAG</text>
    <rect x="${padLeft}" y="${barY}" width="${barW}" height="${barH}" rx="2" fill="var(--well)" stroke="var(--rule-strong)" stroke-width="1"/>
    <rect x="${xBase}" y="${barY}" width="${wBounds}" height="${barH}" rx="1" fill="var(--accent-soft)" stroke="var(--accent)" stroke-width="1.5"/>
    <text x="${padLeft}" y="${barY - 13}" text-anchor="start" fill="var(--ink-muted)" font-size="11" class="mono">R_min ${fmtHex(refMin, fmt.hexDigits)}</text>
    <text x="${padLeft + barW}" y="${barY - 13}" text-anchor="end" fill="var(--ink-muted)" font-size="11" class="mono">R_max ${fmtHex(refMax, fmt.hexDigits)}</text>
    <line x1="${xBase}" y1="${barY + barH}" x2="${xBase}" y2="${barY + barH + 9}" stroke="var(--accent)" stroke-width="1.5"/>
    <text x="${bx}" y="${by}" text-anchor="${bAnchor}" fill="var(--ink)" font-size="11.5" class="mono">${bLabel}</text>
    <line x1="${xTop}" y1="${barY + barH}" x2="${xTop}" y2="${ty - 13}" stroke="var(--accent)" stroke-width="1.5" stroke-dasharray="${ty > by ? '2 2' : 'none'}"/>
    <text x="${tx}" y="${ty}" text-anchor="${tAnchor}" fill="var(--ink)" font-size="11.5" class="mono">${tLabel}</text>
    <line x1="${xAddr}" y1="${barY - 4}" x2="${xAddr}" y2="${barY + barH + 5}" stroke="${cursorColor}" stroke-width="2"/>
    <polygon points="${xAddr - 4.5},${barY - 9} ${xAddr + 4.5},${barY - 9} ${xAddr},${barY - 2}" fill="${cursorColor}"/>
    <text x="${Math.max(76, Math.min(784, xAddr))}" y="15" text-anchor="middle" fill="${cursorColor}" font-size="11.5" font-weight="600" class="mono">a (${!isRep ? 'unrep' : (b.inBounds ? 'in-bounds' : 'OOB rep')})</text>
  `;
}

export function renderInspector(cap, state, onChange) {
  const fmt = FORMATS[state.fmtId];
  const b = cap.bounds;
  const row = (label, val, sub = '') =>
    `<tr><th>${label}</th><td>${val}${sub ? `<span class="ledger-sub">${sub}</span>` : ''}</td></tr>`;

  document.getElementById('decoded-grid').innerHTML = [
    row('Base (b)', fmtHex(b.base, fmt.hexDigits)),
    row('Top (t)', fmtHex(b.top, fmt.hexDigits)),
    row('Length (t − b)', fmtHex(b.length, 0), fmtBytes(b.length)),
    row('Offset (a − b)', (b.offset < 0n ? '-' : '') + fmtHex(b.offset < 0n ? -b.offset : b.offset, 0), `${b.offset.toString()} B`),
    row('Representable Min', fmtHex(b.repMin, fmt.hexDigits)),
    row('Representable Max', fmtHex(b.repMax, fmt.hexDigits)),
  ].join('');

  const mini = (k, v) =>
    `<div class="math-cell"><span class="math-k">${k}</span><div class="math-v">${v}</div></div>`;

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
      ? '<span class="math-tag math-tag-err">INVALID (X=0)</span>'
      : (warnToggle
        ? '<span class="math-tag math-tag-warn">⚠ invalid if P=1</span>'
        : '<span class="math-tag math-tag-hint">⇄</span>');
    const title = isInvalidMode
      ? 'P=1 with X=0 is an illegal RV64Y encoding. Click to reset to Cap Mode (P=0).'
      : (warnToggle
        ? 'Warning: X=0, so toggling to Int Mode (P=1) will produce an illegal AP/P encoding.'
        : 'Click to toggle Pointer Mode (P=0 Cap / P=1 Int)');
    modeCellHtml = `
      <div class="math-cell math-cell-edit">
        <button type="button" id="math-mode-btn" class="math-btn ${cls}" title="${title}">
          <span class="math-k-row"><span class="math-k">Mode</span>${tagHtml}</span>
          <span class="math-v">${escapeHtml(cap.meta.modeName)}</span>
        </button>
      </div>`;
    typeCellHtml = `
      <div class="math-cell math-cell-edit">
        <button type="button" id="math-type-btn" class="math-btn" title="Click to toggle Sentry (CT=0 Unsealed / CT=1 Sentry)">
          <span class="math-k-row"><span class="math-k">Type / Sealed</span><span class="math-tag math-tag-hint">⇄</span></span>
          <span class="math-v">${escapeHtml(cap.meta.otypeName)}</span>
        </button>
      </div>`;
  } else if (state.fmtId === 'rv32y') {
    const canToggleMode = Boolean(cap.meta.perms.X);
    modeCellHtml = `
      <div class="math-cell math-cell-edit">
        <button type="button" id="math-mode-btn" class="math-btn" ${canToggleMode ? '' : 'disabled'} title="${canToggleMode ? 'Click to toggle Pointer Mode (P=0 Cap / P=1 Int)' : 'Mode bit P only applies to executable (Q1) capabilities in RV32Y'}">
          <span class="math-k-row"><span class="math-k">Mode</span>${canToggleMode ? '<span class="math-tag math-tag-hint">⇄</span>' : ''}</span>
          <span class="math-v">${escapeHtml(cap.meta.modeName)}</span>
        </button>
      </div>`;
    typeCellHtml = `
      <div class="math-cell math-cell-edit">
        <button type="button" id="math-type-btn" class="math-btn" title="Click to toggle Sentry (CT=0 Unsealed / CT=1 Sentry)">
          <span class="math-k-row"><span class="math-k">Type / Sealed</span><span class="math-tag math-tag-hint">⇄</span></span>
          <span class="math-v">${escapeHtml(cap.meta.otypeName)}</span>
        </button>
      </div>`;
  } else if (state.fmtId === 'cc128m') {
    const ot = OTYPES.cc128m;
    modeCellHtml = `
      <div class="math-cell math-cell-edit">
        <button type="button" id="math-mode-btn" class="math-btn" title="Click to toggle Morello Executive (1) / Restricted (0)">
          <span class="math-k-row"><span class="math-k">Mode</span><span class="math-tag math-tag-hint">⇄</span></span>
          <span class="math-v">${escapeHtml(cap.meta.modeName)}</span>
        </button>
      </div>`;
    const known = [ot.UNSEALED, ot.SENTRY, ot.LOAD_PAIR_BRANCH, ot.LOAD_BRANCH];
    const customOt = !known.includes(cap.meta.otype) ? `<option value="${cap.meta.otype}" selected>Sealed (0x${cap.meta.otype.toString(16)})</option>` : '';
    typeCellHtml = `
      <div class="math-cell">
        <label for="math-type-sel" class="math-k">Type / Sealed</label>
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
      <div class="math-cell math-cell-edit">
        <button type="button" id="math-mode-btn" class="math-btn" title="Click to toggle CC128 Flags / Mode bit">
          <span class="math-k-row"><span class="math-k">Mode</span><span class="math-tag math-tag-hint">⇄</span></span>
          <span class="math-v">${escapeHtml(cap.meta.modeName)}</span>
        </button>
      </div>`;
    const known = [ot.UNSEALED, ot.SENTRY, ot.INDIRECT_PAIR, ot.INDIRECT_SENTRY];
    const customCc128 = !known.includes(cap.meta.otype) ? `<option value="${cap.meta.otype}" selected>${escapeHtml(cap.meta.otypeName)}</option>` : '';
    typeCellHtml = `
      <div class="math-cell">
        <label for="math-type-sel" class="math-k">Type / Sealed</label>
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
    mini('Exponent E', `${b.E} (EF=${b.ef})`),
    mini(`B / T (MW=${fmt.mw})`, `0x${b.B.toString(16)} / 0x${b.T.toString(16)}`),
    mini('A / R', `0x${b.A.toString(16)} / 0x${b.R.toString(16)}`),
    mini('c_b / c_t', `${b.cb >= 0 ? '+' : ''}${b.cb} / ${b.ct >= 0 ? '+' : ''}${b.ct}`),
    mini('LCout / LMSB', `${b.lCout} / ${b.lMsb}`),
    mini('Granularity', `2^${b.alignBits} (${fmtBytes(b.granularity)})`),
    modeCellHtml,
    typeCellHtml,
  ].join('');

  document.getElementById('math-mode-btn')?.addEventListener('click', () => {
    if (state.fmtId === 'rv64y') state.metaRaw ^= (1n << BigInt(f.MODE.lo));
    else if (state.fmtId === 'rv32y') { if (cap.meta.perms.X) state.metaRaw ^= (1n << BigInt(f.MODE.lo)); }
    else if (state.fmtId === 'cc128m') state.metaRaw ^= (1n << BigInt(f.ALL_PERMS.lo + 1));
    else state.metaRaw ^= (1n << BigInt(f.FLAGS.lo));
    onChange();
  });
  document.getElementById('math-type-btn')?.addEventListener('click', () => {
    state.metaRaw ^= (1n << BigInt(f.OTYPE.lo));
    onChange();
  });
  document.getElementById('math-type-sel')?.addEventListener('change', e => {
    state.metaRaw = setBits(state.metaRaw, f.OTYPE.hi, f.OTYPE.lo, BigInt(e.target.value));
    onChange();
  });

  const permsEl = document.getElementById('perms-panel');
  if (state.fmtId === 'rv64y') {
    const lv = state.lvbits ? 1 : 0;
    document.getElementById('perm-encoding-badge').textContent = `AP=0x${cap.meta.ap.toString(16).padStart(2, '0')} P=${cap.meta.mode} ${lv ? `G=${cap.meta.gl} ` : ''}SDP=0x${cap.meta.sdp.toString(16)}`;
    permsEl.innerHTML = `
      ${cap.meta.permsValid === false ? '<div class="alert-box">Illegal AP/P encoding — architectural permissions decode to NONE. Toggle any permission below to legalize via <span class="mono">cc128r_legalize_permissions</span>.</div>' : ''}
      <div class="perm-grid-2">
        ${RV64Y_PERMS.map(p => {
          const disabled = !lv && p.requiresLevels;
          const on = Boolean(cap.meta.perms[p.key]);
          return `
          <label class="perm-switch ${on ? 'on' : ''} ${disabled ? 'disabled' : ''}">
            <input type="checkbox" class="rv64-perm-cb" data-key="${p.key}" ${on ? 'checked' : ''} ${disabled ? 'disabled' : ''}/>
            <span style="min-width:0">
              <span class="perm-name">${p.name}</span>
              <span class="perm-desc">${disabled ? 'Reserved 0 (needs Zylevels1)' : p.desc}</span>
            </span>
          </label>`;
        }).join('')}
      </div>
      <div class="perm-extras">
        <label class="${lv ? '' : 'muted'}" style="${lv ? '' : 'opacity:0.45; cursor:not-allowed'}"><input id="rv64-gl-cb" type="checkbox" ${cap.meta.gl ? 'checked' : ''} ${lv ? '' : 'disabled'}/> Global (G)</label>
      </div>`;
    permsEl.querySelectorAll('.rv64-perm-cb').forEach(cb => cb.addEventListener('change', () => {
      const k = cb.dataset.key;
      let req = cap.meta.hwperms | (lv && cap.meta.gl ? RVY_PERM_BITS.G : 0);
      if (cb.checked) {
        req |= RVY_PERM_BITS[k];
        if (k === 'C' && !(req & (RVY_PERM_BITS.R | RVY_PERM_BITS.W))) req |= RVY_PERM_BITS.R;
        if (k === 'LM' || k === 'LG') req |= RVY_PERM_BITS.C | RVY_PERM_BITS.R;
        if (k === 'SL') req |= RVY_PERM_BITS.C | RVY_PERM_BITS.W;
        if (k === 'ASR') req |= RVY_PERM_BITS.X;
      } else {
        req &= ~RVY_PERM_BITS[k];
      }
      state.metaRaw = setRvyPerms('rv64y', state.metaRaw, state.addr, state.tag, lv, req);
      onChange();
    }));
    document.getElementById('rv64-gl-cb').addEventListener('change', e => {
      state.metaRaw = setBits(state.metaRaw, f.LEVEL.hi, f.LEVEL.lo, e.target.checked ? 1n : 0n);
      onChange();
    });
  } else if (state.fmtId === 'rv32y') {
    const lv = state.lvbits ? 1 : 0;
    const d = cap.meta.apDecoded;
    const rv32Keys = lv ? ['R', 'W', 'C', 'LM', 'LG', 'SL', 'X', 'ASR'] : ['R', 'W', 'C', 'LM', 'X', 'ASR'];
    const legalCodes = RV32Y_AP_TABLE[lv].filter(e => e.valid).map(e => e.raw);
    document.getElementById('perm-encoding-badge').textContent = `AP=0x${cap.meta.apm.toString(16).padStart(2, '0')} (Q${d.quadrant}.${d.field}) ${lv ? `G=${cap.meta.gl}` : 'lvbits=0'}`;
    permsEl.innerHTML = `
      <div class="diff-box">
        <div class="row-between">
          <strong style="${d.reserved ? 'color:var(--err)' : ''}">${escapeHtml(d.label)}</strong>
          <span class="mono muted">Q${d.quadrant} / 0b${d.raw.toString(2).padStart(5, '0')}</span>
        </div>
        <div class="perm-badge-row">
          ${rv32Keys.map(k => `<span class="perm-pill ${cap.meta.perms[k] ? 'on' : ''}">${k}</span>`).join('')}
        </div>
        <div style="margin-top:4px">
          <label for="rv32-apm-sel" class="field-label">Legal RV32Y Compressed AP Encoding${lv ? '' : ' (lvbits=0)'}</label>
          <select id="rv32-apm-sel">
            ${d.reserved ? `<option value="${cap.meta.apm}" selected disabled>0x${cap.meta.apm.toString(16).padStart(2, '0')} — ${escapeHtml(d.label)}</option>` : ''}
            ${legalCodes.map(code => {
              const info = decodeRv32yApM(code, lv);
              return `<option value="${code}" ${code === cap.meta.apm ? 'selected' : ''}>0x${code.toString(16).padStart(2, '0')} (Q${info.quadrant}.${info.field}) — ${escapeHtml(info.label)}</option>`;
            }).join('')}
          </select>
        </div>
        <div class="perm-extras" style="padding-top:4px">
          <label class="${lv ? '' : 'muted'}" style="${lv ? '' : 'opacity:0.45; cursor:not-allowed'}"><input id="rv32-gl-cb" type="checkbox" ${cap.meta.gl ? 'checked' : ''} ${lv ? '' : 'disabled'}/> Global (G)</label>
        </div>
      </div>`;
    document.getElementById('rv32-apm-sel').addEventListener('change', e => {
      state.metaRaw = setBits(state.metaRaw, f.AP_M.hi, f.AP_M.lo, BigInt(e.target.value));
      onChange();
    });
    document.getElementById('rv32-gl-cb').addEventListener('change', e => {
      state.metaRaw = setBits(state.metaRaw, f.LEVEL.hi, f.LEVEL.lo, e.target.checked ? 1n : 0n);
      onChange();
    });
  } else if (state.fmtId === 'cc128m') {
    document.getElementById('perm-encoding-badge').textContent = `PERMS=0x${cap.meta.permsMask.toString(16).padStart(5, '0')} OT=0x${cap.meta.otype.toString(16)} TBI=0x${cap.meta.flags.toString(16).padStart(2, '0')}`;
    permsEl.innerHTML = `
      <div class="perm-grid-3">
        ${CC128M_PERM_BITS.map(p => {
          const on = Boolean(cap.meta.perms[p.key]);
          return `
          <label class="perm-switch ${on ? 'on' : ''}">
            <input type="checkbox" class="cc128m-perm-cb" data-bit="${p.bit}" ${on ? 'checked' : ''}/>
            <span class="perm-name" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap">${p.key}</span>
          </label>`;
        }).join('')}
      </div>
      <div style="margin-top:8px">
        <label for="morello-tbi-input" class="field-label">TBI Flags (addr[63:56])</label>
        <input id="morello-tbi-input" type="text" value="0x${cap.meta.flags.toString(16).padStart(2, '0')}" />
      </div>`;
    permsEl.querySelectorAll('.cc128m-perm-cb').forEach(cb => cb.addEventListener('change', () => {
      const bit = f.ALL_PERMS.lo + Number(cb.dataset.bit);
      state.metaRaw = setBits(state.metaRaw, bit, bit, cb.checked ? 1n : 0n);
      onChange();
    }));
    document.getElementById('morello-tbi-input').addEventListener('change', e => {
      const parsed = parseNumInput(e.target.value);
      e.target.toggleAttribute('aria-invalid', parsed === null);
      if (parsed === null) return;
      const tbi = parsed & 0xffn;
      state.addr = (tbi << 56n) | (state.addr & 0x00ffffffffffffffn);
      onChange();
    });
  } else {
    document.getElementById('perm-encoding-badge').textContent = `HW=0x${cap.meta.hwperms.toString(16).padStart(3, '0')} U=0x${cap.meta.uperms.toString(16)} OT=0x${cap.meta.otype.toString(16)}`;
    permsEl.innerHTML = `
      <div class="perm-grid-3">
        ${CC128_PERM_BITS.map(p => {
          const on = Boolean(cap.meta.perms[p.key]);
          return `
          <label class="perm-switch ${on ? 'on' : ''}">
            <input type="checkbox" class="cc128-perm-cb" data-bit="${p.bit}" ${on ? 'checked' : ''}/>
            <span class="perm-name">${p.key}</span>
          </label>`;
        }).join('')}
      </div>`;
    permsEl.querySelectorAll('.cc128-perm-cb').forEach(cb => cb.addEventListener('change', () => {
      const bit = f.HWPERMS.lo + Number(cb.dataset.bit);
      state.metaRaw = setBits(state.metaRaw, bit, bit, cb.checked ? 1n : 0n);
      onChange();
    }));
  }
}

export function renderBuilder(state) {
  const fmt = FORMATS[state.fmtId];
  const baseEl = document.getElementById('bld-base');
  const lenEl = document.getElementById('bld-len');
  const parsedBase = parseNumInput(baseEl.value);
  const parsedLen = parseNumInput(lenEl.value);
  baseEl.toggleAttribute('aria-invalid', parsedBase === null);
  lenEl.toggleAttribute('aria-invalid', parsedLen === null);
  if (parsedBase === null || parsedLen === null) return;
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

export function renderSimTrace(state) {
  const el = document.getElementById('sim-trace');
  if (!state.simLog.length) {
    el.innerHTML = '<div class="muted" style="font-size:11.5px; padding:8px; border:1px dashed var(--rule)">No instructions executed yet.</div>';
    return;
  }
  el.innerHTML = state.simLog.map((entry, idx) => `
    <div class="trace-item ${entry.detagged ? 'detag' : ''}">
      <div class="trace-top">
        <span>#${state.simLog.length - idx} ${escapeHtml(entry.cmd)}</span>
        <span style="color:${entry.tag ? 'var(--ok)' : 'var(--err)'}">TAG=${entry.tag ? '1' : '0'}</span>
      </div>
      <div class="trace-note">${entry.notes.map(escapeHtml).join(' · ')}</div>
      <div class="trace-xor">
        &Delta;meta=${fmtHex(entry.metaXor, entry.hexDigits)} &middot; &Delta;addr=${fmtHex(entry.addrXor, entry.hexDigits)}
      </div>
    </div>
  `).join('');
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
    tbody.innerHTML = '<tr><td colspan="7" class="muted">Paste register lines above or click "Load Sample".</td></tr>';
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
      <td data-label="Address" class="mono">${fmtHex(r.cap.addr, fmt.hexDigits)}</td>
      <td data-label="Base .. Top" class="mono">${r.cap.bounds.malformed ? 'MALFORMED' : `${fmtHex(r.cap.bounds.base, 8)} .. ${fmtHex(r.cap.bounds.top, 8)}`}</td>
      <td data-label="Length" class="mono">${fmtBytes(r.cap.bounds.length)}</td>
      <td data-label="Perms" class="mono">${escapeHtml(permSummaryString(r.cap, state.lvbits))}${r.cap.meta.sealed ? ' [SEALED]' : ''}</td>
      <td data-label="Action"><button type="button" class="btn btn-sm load-dump-btn" data-idx="${i}" aria-label="Inspect ${escapeHtml(r.reg)}">Inspect</button></td>
    </tr>
  `).join('');

  tbody.querySelectorAll('.load-dump-btn').forEach(btn => {
    btn.addEventListener('click', () => onInspect(rows[Number(btn.dataset.idx)].cap));
  });
}
