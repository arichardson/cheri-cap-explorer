import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const distDir = path.join(rootDir, 'dist');

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(path.join(distDir, 'wasm'), { recursive: true });
fs.cpSync(path.join(rootDir, 'index.html'), path.join(distDir, 'index.html'));
fs.cpSync(path.join(rootDir, 'manifest.webmanifest'), path.join(distDir, 'manifest.webmanifest'));
fs.cpSync(path.join(rootDir, 'icons'), path.join(distDir, 'icons'), { recursive: true });
fs.cpSync(path.join(rootDir, 'screenshots'), path.join(distDir, 'screenshots'), { recursive: true });
fs.cpSync(path.join(rootDir, 'sw.js'), path.join(distDir, 'sw.js'));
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
  .filter((file) => file.rel !== 'sw.js')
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

const isVersionedAsset = (rel) =>
  rel === 'styles/main.css' || rel.startsWith('src/') || rel === 'wasm/cheri_cap.wasm';

const precacheUrls = [
  './',
  ...files
    .filter((file) => !file.rel.startsWith('screenshots/'))
    .map((file) => (isVersionedAsset(file.rel) ? `./${file.rel}?v=${ver}` : `./${file.rel}`)),
];

const swPath = path.join(distDir, 'sw.js');
let sw = fs.readFileSync(swPath, 'utf8');
const cacheNameRe = /const CACHE_NAME = '[^']+';/;
const precacheRe = /const PRECACHE_URLS = \[[\s\S]*?\];/;
if (!cacheNameRe.test(sw)) {
  throw new Error('Missing CACHE_NAME declaration in dist/sw.js');
}
if (!precacheRe.test(sw)) {
  throw new Error('Missing PRECACHE_URLS declaration in dist/sw.js');
}
const precacheLiteral = `const PRECACHE_URLS = [\n${precacheUrls.map((u) => `  '${u}',`).join('\n')}\n];`;
sw = sw
  .replace(cacheNameRe, `const CACHE_NAME = 'cheri-cap-${ver}';`)
  .replace(precacheRe, precacheLiteral);
fs.writeFileSync(swPath, sw);

console.log(`dist/ built (v=${ver})`);
