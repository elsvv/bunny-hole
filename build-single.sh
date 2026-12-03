#!/bin/bash
set -e

mkdir -p dist

# Bundle everything into one standalone offline HTML file (for USB / air-gap use)
./node_modules/.bin/esbuild src/main.ts \
  --bundle --minify --format=iife --target=es2022 --charset=utf8 \
  --mangle-props="^t_" --legal-comments=none --drop:debugger \
  --outfile=dist/_offline.tmp.js

node -e "
const fs = require('fs'), zlib = require('zlib');
const html = fs.readFileSync('index.html', 'utf8').replace(/\r?\n\s*/g, '').replace(/>\s+</g, '><').trim();
const js = fs.readFileSync('dist/_offline.tmp.js', 'utf8')
  .replace(/>\n\s+</g, '><')
  .replace(/\`\n\s+</g, '\`<')
  .replace(/>\n\s+\`/g, '>\`');
const out = html.replace('<script type=\"module\" src=\"main.js\"></script>', () => '<script>' + js + '</script>');
fs.writeFileSync('dist/bunny-hole-offline.html', out);
fs.unlinkSync('dist/_offline.tmp.js');
const b = Buffer.from(out);
console.log('Single-file offline build complete:');
console.log('  dist/bunny-hole-offline.html  ' + b.length + ' B raw (' + zlib.gzipSync(b, { level: 9 }).length + ' B gzip, ' + zlib.brotliCompressSync(b).length + ' B brotli)');
"
