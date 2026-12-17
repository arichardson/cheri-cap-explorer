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
  if (!s) return 0n;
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
