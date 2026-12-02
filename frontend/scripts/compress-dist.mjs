import { readdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';

const distDir = new URL('../dist', import.meta.url).pathname;

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...walk(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

let rawTotal = 0;
let gzTotal = 0;
const files = walk(distDir);

for (const file of files) {
  if (file.endsWith('.gz') || file.endsWith('.br')) continue;
  const raw = readFileSync(file);
  const gz = gzipSync(raw, { level: 9 });
  rawTotal += raw.length;
  gzTotal += gz.length;
  writeFileSync(`${file}.gz`, gz);

  // Remove raw JS/CSS bundles in assets/ to prevent rust-embed double-embedding.
  // Keep raw index.html alongside index.html.gz for plain HTTP clients without Accept-Encoding.
  if (file.includes('/assets/') && (file.endsWith('.js') || file.endsWith('.css'))) {
    unlinkSync(file);
  }
}

console.log(
  `[compress-dist] compressed ${files.length} files: raw=${(rawTotal / 1024).toFixed(2)} KiB -> gz=${(gzTotal / 1024).toFixed(2)} KiB`,
);
if (gzTotal > 80 * 1024) {
  console.error(`[compress-dist] ERROR: gzipped size ${(gzTotal / 1024).toFixed(2)} KiB exceeds 80 KiB budget!`);
  process.exit(1);
}
