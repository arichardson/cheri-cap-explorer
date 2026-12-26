// Bit manipulation, numeric parsing, and display formatting helpers.

export function getBits(val, hi, lo) {
  const width = BigInt(hi - lo + 1);
  return (val >> BigInt(lo)) & ((1n << width) - 1n);
}

export function setBits(val, hi, lo, fieldVal) {
  const width = BigInt(hi - lo + 1);
  const mask = ((1n << width) - 1n) << BigInt(lo);
  return (val & ~mask) | ((BigInt(fieldVal) << BigInt(lo)) & mask);
}

export function bitLength(n) {
  return n <= 0n ? 0 : n.toString(2).length;
}

export function fmtHex(val, digits = 16) {
  if (val < 0n) return '-0x' + (-val).toString(16);
  const s = val.toString(16);
  return '0x' + (s.length < digits ? s.padStart(digits, '0') : s);
}

export function fmtBytes(n) {
  if (n === 0n) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
  let u = 0;
  let v = n;
  while (u < units.length - 1 && v >= 1024n && (v % 1024n === 0n)) {
    v /= 1024n;
    u++;
  }
  if (u > 0) return `${v.toString()} ${units[u]}`;
  const num = Number(n);
  if (Number.isFinite(num) && num >= 1024) {
    const exp = Math.min(units.length - 1, Math.floor(Math.log2(num) / 10));
    return `${(num / Math.pow(1024, exp)).toFixed(2)} ${units[exp]}`;
  }
  return `${n.toString()} B`;
}

export function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function parseNumInput(str) {
  const s = (str || '').trim().replace(/_/g, '');
  if (!s) return null;
  const suffixMatch = s.match(/^(-?\d+)([kmgtKMGT])[iI]?[bB]?$/);
  if (suffixMatch) {
    const mult = { k: 10n, m: 20n, g: 30n, t: 40n }[suffixMatch[2].toLowerCase()];
    return BigInt(suffixMatch[1]) << mult;
  }
  if (/^-?0[xX][0-9a-fA-F]+$/.test(s)) {
    return s.startsWith('-') ? -BigInt(s.slice(1)) : BigInt(s);
  }
  if (/^-?\d+$/.test(s)) return BigInt(s);
  if (/^[0-9a-fA-F]+$/.test(s)) return BigInt('0x' + s);
  return null;
}

export function setFieldError(inputEl, errEl, msg) {
  if (!inputEl) return;
  const hasErr = Boolean(msg);
  inputEl.setAttribute('aria-invalid', String(hasErr));
  if (!errEl) return;
  errEl.textContent = hasErr ? msg : '';
  errEl.classList.toggle('hidden', !hasErr);
  if (errEl.id) {
    const ids = (inputEl.getAttribute('aria-describedby') || '')
      .split(/\s+/)
      .filter((id) => id && id !== errEl.id);
    if (hasErr) ids.push(errEl.id);
    if (ids.length) inputEl.setAttribute('aria-describedby', ids.join(' '));
    else inputEl.removeAttribute('aria-describedby');
  }
}

export function permSummaryString(cap, lvbits = 1) {
  const p = cap.meta.perms;
  const keys = cap.fmtId === 'cc128'
    ? ['R', 'W', 'X', 'LC', 'SC', 'SL', 'G', 'ASR']
    : (cap.fmtId === 'cc128m'
      ? ['R', 'W', 'X', 'LC', 'SC', 'SL', 'ML', 'Exec', 'G', 'Sys']
      : (lvbits ? ['R', 'W', 'X', 'C', 'LM', 'LG', 'SL', 'ASR'] : ['R', 'W', 'X', 'C', 'LM', 'ASR']));
  const active = keys.filter(k => p[k]);
  return active.length ? active.join(' ') : 'NONE';
}

export function parseCapHexInput(str, fmt) {
  const s = (str || '').trim();
  if (!s) return null;
  const parts = s.split(/[\s_:-]+/).filter(Boolean);
  const hexTok = /^(?:0[xX])?[0-9a-fA-F]+$/;
  if (parts.length === 2) {
    if (!hexTok.test(parts[0]) || !hexTok.test(parts[1])) return null;
    const hiStr = parts[0].replace(/^0[xX]/, '');
    const loStr = parts[1].replace(/^0[xX]/, '');
    return {
      hi: BigInt('0x' + hiStr) & fmt.metaMask,
      lo: BigInt('0x' + loStr) & fmt.addrMask,
    };
  }
  if (parts.length === 1 && hexTok.test(parts[0])) {
    const clean = parts[0].replace(/^0[xX]/, '');
    const totalDigits = fmt.hexDigits * 2;
    if (clean.length > totalDigits) return null;
    const padded = clean.padStart(totalDigits, '0');
    const hiStr = padded.slice(0, fmt.hexDigits);
    const loStr = padded.slice(fmt.hexDigits);
    return {
      hi: BigInt('0x' + hiStr) & fmt.metaMask,
      lo: BigInt('0x' + loStr) & fmt.addrMask,
    };
  }
  return null;
}

export function formatCapText(cap, lvbits = 1) {
  const p = cap.meta.perms;
  let permStr;
  if (cap.fmtId === 'rv64y' || cap.fmtId === 'rv32y') {
    const chars = [];
    if (p.R) chars.push('r');
    if (p.W) chars.push('w');
    if (p.X) chars.push('x');
    if (p.C) chars.push('C');
    if (p.LM) chars.push('M');
    if (lvbits && p.LG) chars.push('G');
    if (lvbits && p.SL) chars.push('L');
    if (p.ASR) chars.push('S');
    permStr = chars.length ? chars.join('') : '-';
  } else if (cap.fmtId === 'cc128m') {
    const chars = [];
    if (p.R) chars.push('r');
    if (p.W) chars.push('w');
    if (p.X) chars.push('x');
    if (p.LC) chars.push('R');
    if (p.SC) chars.push('W');
    if (p.SL) chars.push('L');
    if (p.ML) chars.push('M');
    if (p.G) chars.push('g');
    if (p.Sys) chars.push('S');
    permStr = chars.length ? chars.join('') : '-';
  } else {
    const chars = [];
    if (p.R) chars.push('r');
    if (p.W) chars.push('w');
    if (p.X) chars.push('x');
    if (p.LC) chars.push('R');
    if (p.SC) chars.push('W');
    if (p.SL) chars.push('L');
    if (p.G) chars.push('G');
    if (p.ASR) chars.push('S');
    permStr = chars.length ? chars.join('') : '-';
  }

  const boundsStr = cap.bounds.malformed
    ? 'malformed'
    : `${fmtHex(cap.bounds.base, 0)}-${fmtHex(cap.bounds.top, 0)}`;
  const flags = [];
  if (!cap.tag) flags.push('invalid');
  if (cap.meta.sealed) {
    if (cap.meta.otypeName.toLowerCase().includes('sentry')) flags.push('sentry');
    else flags.push(`sealed:0x${(cap.meta.otype ?? cap.meta.ct ?? 0).toString(16)}`);
  }
  if ((cap.fmtId === 'rv64y' || cap.fmtId === 'rv32y') && cap.meta.mode === 1) flags.push('int');
  if (cap.fmtId === 'cc128m' && cap.meta.mode === 1) flags.push('exec');
  if (cap.meta.permsValid === false) flags.push('illegal-perms');

  const suffix = flags.length ? ` (${flags.join(',')})` : '';
  return `${fmtHex(cap.addr, 0)} [${permStr},${boundsStr}]${suffix}`;
}

export function encodeStateHash(state) {
  const params = new URLSearchParams();
  params.set('fmt', state.fmtId);
  params.set('hi', state.metaRaw.toString(16));
  params.set('lo', state.addr.toString(16));
  params.set('tag', state.tag ? '1' : '0');
  if (state.fmtId === 'rv64y' || state.fmtId === 'rv32y') {
    params.set('lv', state.lvbits ? '1' : '0');
  }
  if (state.fmtId === 'cc128') {
    params.set('xor', state.cc128MemXor ? '1' : '0');
  }
  return params.toString();
}

export function decodeStateHash(hashStr, validFmtIds) {
  const raw = (hashStr || '').replace(/^#/, '').trim();
  if (!raw) return null;
  const params = new URLSearchParams(raw);
  const fmtId = params.get('fmt');
  const hiStr = params.get('hi');
  const loStr = params.get('lo');
  if (!fmtId || !validFmtIds.includes(fmtId) || hiStr === null || loStr === null) return null;
  const hexRe = /^(?:0[xX])?[0-9a-fA-F]+$/;
  if (!hexRe.test(hiStr) || !hexRe.test(loStr)) return null;
  let hi, lo;
  try {
    hi = BigInt('0x' + hiStr.replace(/^0[xX]/, ''));
    lo = BigInt('0x' + loStr.replace(/^0[xX]/, ''));
  } catch {
    return null;
  }
  const tagParam = params.get('tag');
  const tag = tagParam === null ? true : tagParam === '1';
  const lvParam = params.get('lv');
  const lvbits = lvParam === '0' ? 0 : 1;
  const xorParam = params.get('xor');
  const cc128MemXor = xorParam === '0' ? false : true;
  return { fmtId, metaRaw: hi, addr: lo, tag, lvbits, cc128MemXor };
}
