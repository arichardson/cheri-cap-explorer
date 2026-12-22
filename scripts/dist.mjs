import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const distDir = path.join(rootDir, 'dist');

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(path.join(distDir, 'wasm'), { recursive: true });
fs.cpSync(path.join(rootDir, 'index.html'), path.join(distDir, 'index.html'));
fs.cpSync(path.join(rootDir, 'styles'), path.join(distDir, 'styles'), { recursive: true });
fs.cpSync(path.join(rootDir, 'src'), path.join(distDir, 'src'), { recursive: true });
fs.cpSync(path.join(rootDir, 'wasm', 'cheri_cap.wasm'), path.join(distDir, 'wasm', 'cheri_cap.wasm'));

function listFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listFiles(full));
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

const files = listFiles(distDir)
  .map((full) => ({
    full,
    rel: path.relative(distDir, full).split(path.sep).join('/'),
  }))
  .sort((a, b) => (a.rel < b.rel ? -1 : (a.rel > b.rel ? 1 : 0)));

const hash = crypto.createHash('sha256');
for (const file of files) {
  hash.update(file.rel);
  hash.update('\0');
  hash.update(fs.readFileSync(file.full));
  hash.update('\0');
}
const ver = hash.digest('hex').slice(0, 10);

const htmlPath = path.join(distDir, 'index.html');
let html = fs.readFileSync(htmlPath, 'utf8');
const cssTarget = 'href="styles/main.css"';
const jsTarget = 'src="src/main.js"';
if (!html.includes(cssTarget)) {
  throw new Error(`Missing ${cssTarget} in dist/index.html`);
}
if (!html.includes(jsTarget)) {
  throw new Error(`Missing ${jsTarget} in dist/index.html`);
}
html = html
  .replace(cssTarget, `href="styles/main.css?v=${ver}"`)
  .replace(jsTarget, `src="src/main.js?v=${ver}"`);
fs.writeFileSync(htmlPath, html);

const importRe = /((?:from|import)\s*['"])(\.[^'"]+\.js)(['"])/g;
const jsFiles = listFiles(path.join(distDir, 'src')).filter((f) => f.endsWith('.js'));
let mainReplacements = 0;

for (const jsFile of jsFiles) {
  const src = fs.readFileSync(jsFile, 'utf8');
  let count = 0;
  const rewritten = src.replace(importRe, (_, prefix, spec, suffix) => {
    count++;
    return `${prefix}${spec}?v=${ver}${suffix}`;
  });
  if (count > 0) fs.writeFileSync(jsFile, rewritten);
  if (path.relative(distDir, jsFile).split(path.sep).join('/') === 'src/main.js') {
    mainReplacements = count;
  }
}

if (mainReplacements === 0) {
  throw new Error('Expected at least one relative JS import replacement in dist/src/main.js');
}

console.log(`dist/ built (v=${ver})`);
