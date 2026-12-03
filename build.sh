#!/bin/bash
set -e

rm -rf dist && mkdir -p dist

# Aggressive code-split build: AST-mangles t_* i18n keys to 1-2 chars across all chunks
./node_modules/.bin/esbuild src/main.ts \
  --bundle --minify --splitting --format=esm --outdir=dist --target=es2022 --charset=utf8 \
  --mangle-props="^t_" --legal-comments=none --drop:debugger

# Minify HTML, strip inter-tag template whitespace, generate minimal PNG icons & versioned PWA sw.js
node -e "
const fs = require('fs');
const crypto = require('crypto');
const zlib = require('zlib');

// 1. Minify index.html & copy PWA assets
let html = fs.readFileSync('index.html', 'utf8')
  .replace(/\r?\n\s*/g, '')
  .replace(/>\s+</g, '><')
  .trim();
fs.writeFileSync('dist/index.html', html);
fs.copyFileSync('src/manifest.webmanifest', 'dist/manifest.webmanifest');
fs.copyFileSync('src/icon.svg', 'dist/icon.svg');

// 2. Generate crisp minimal monochrome Bunny Hole PNG icons (192x192 & 512x512) with zero external deps
function crc32(buf) {
  let c = -1;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return (c ^ -1) >>> 0;
}
function pngChunk(type, data) {
  const b = Buffer.alloc(12 + data.length);
  b.writeUInt32BE(data.length, 0);
  b.write(type, 4, 4, 'ascii');
  data.copy(b, 8);
  b.writeUInt32BE(crc32(b.subarray(4, 8 + data.length)), 8 + data.length);
  return b;
}
function makeIconPng(size) {
  // Palette PNG (colorType=3, 2 colors: #121212 bg, #f5f5f5 fg) -> ultra-tiny (~1 KB)!
  const s = size / 512;
  const rows = Buffer.alloc(size * (size + 1));
  const inRoundRect = (x, y, rx, ry, rw, rh, r) => {
    const cx = Math.max(rx + r, Math.min(x, rx + rw - r));
    const cy = Math.max(ry + r, Math.min(y, ry + rh - r));
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r;
  };
  for (let py = 0; py < size; py++) {
    const rowOff = py * (size + 1);
    rows[rowOff] = 0; // filter none
    const y = (py + 0.5) / s;
    for (let px = 0; px < size; px++) {
      const x = (px + 0.5) / s;
      // Rabbit ears + head circle
      const earL = inRoundRect(x, y, 166, 76, 56, 168, 28);
      const earR = inRoundRect(x, y, 290, 76, 56, 168, 28);
      const head = (x - 256) ** 2 + (y - 316) ** 2 <= 118 * 118;
      // Keyhole cutout inside head
      const holeTop = (x - 256) ** 2 + (y - 296) ** 2 <= 28 * 28;
      const holeStem = y >= 308 && y <= 376 && Math.abs(x - 256) <= 18 + ((y - 308) / 68) * 12;
      const fg = (earL || earR || head) && !(holeTop || holeStem);
      rows[rowOff + 1 + px] = fg ? 1 : 0;
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; ihdr[9] = 3; // 8-bit indexed palette
  const plte = Buffer.from([0x12, 0x12, 0x12, 0xf5, 0xf5, 0xf5]);
  const idat = zlib.deflateSync(rows, { level: 9 });
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk('IHDR', ihdr),
    pngChunk('PLTE', plte),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}
fs.writeFileSync('dist/icon-192.png', makeIconPng(192));
fs.writeFileSync('dist/icon-512.png', makeIconPng(512));

// 3. Safely strip HTML indentation inside JS template literals (>\\n  < -> ><)
const files = fs.readdirSync('dist').filter(f => f.endsWith('.js'));
const hash = crypto.createHash('sha256').update(html);
for (const f of files) {
  const p = 'dist/' + f;
  let s = fs.readFileSync(p, 'utf8')
    .replace(/>\n\s+</g, '><')
    .replace(/\`\n\s+</g, '\`<')
    .replace(/>\n\s+\`/g, '>\`');
  fs.writeFileSync(p, s);
  hash.update(s);
}

// 4. Emit minified offline-first PWA Service Worker stamped with build hash & chunk list
const ver = hash.digest('hex').slice(0, 8);
const allFiles = files.map(f => './' + f);
const swSrc = fs.readFileSync('src/sw.js', 'utf8')
  .replace('__VER__', ver)
  .replace('__ALL_FILES__', JSON.stringify(allFiles));
fs.writeFileSync('dist/_sw.tmp.js', swSrc);
"

./node_modules/.bin/esbuild dist/_sw.tmp.js --minify --target=es2022 --legal-comments=none --outfile=dist/sw.js
rm -f dist/_sw.tmp.js

echo "Build complete:"
printf "  %-28s %8s %9s %9s\n" "file" "raw" "gzip" "brotli"
node -e "
const fs = require('fs'), zlib = require('zlib');
const pwa = ['index.html', 'manifest.webmanifest', 'icon.svg', 'icon-192.png', 'icon-512.png', 'sw.js'];
const jsFiles = fs.readdirSync('dist').filter(f => f.endsWith('.js') && f !== 'sw.js').sort();
let tRaw = 0, tGz = 0, tBr = 0;
for (const f of [...pwa, ...jsFiles]) {
  const b = fs.readFileSync('dist/' + f);
  const gz = zlib.gzipSync(b, { level: 9 }).length;
  const br = zlib.brotliCompressSync(b).length;
  if (f.endsWith('.js') && f !== 'sw.js') { tRaw += b.length; tGz += gz; tBr += br; }
  console.log('  ' + f.padEnd(28) + String(b.length).padStart(7) + ' B' + String(gz).padStart(8) + ' B' + String(br).padStart(8) + ' B');
}
console.log('  --------------------------------------------------------');
console.log('  ' + 'all JS chunks combined'.padEnd(28) + String(tRaw).padStart(7) + ' B' + String(tGz).padStart(8) + ' B' + String(tBr).padStart(8) + ' B');
"
