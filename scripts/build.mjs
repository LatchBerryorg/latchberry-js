// Derives the CommonJS and browser builds from src/index.mjs. No bundler needed.
//   node scripts/build.mjs
import { readFileSync, writeFileSync, mkdirSync, copyFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const src = readFileSync(join(root, 'src', 'index.mjs'), 'utf8');

const EXPORT_RE = /\nexport \{([\s\S]*?)\};\nexport default Latchberry;\s*$/;
const m = EXPORT_RE.exec(src);
if (!m) throw new Error('export block not found at the end of src/index.mjs');
const names = m[1].split(',').map((s) => s.trim()).filter(Boolean);
const body = src.slice(0, m.index);

mkdirSync(join(root, 'dist'), { recursive: true });

// ESM (copy, so "dist" is self-contained)
writeFileSync(join(root, 'dist', 'index.mjs'), src);

// CommonJS
const cjs = `'use strict';\n${body}\nmodule.exports = { ${names.join(', ')} };\nmodule.exports.default = Latchberry;\n`;
writeFileSync(join(root, 'dist', 'index.cjs'), cjs);

// Browser global: window.Latchberry (the class) with every other export attached to it.
const attach = names.filter((n) => n !== 'Latchberry').map((n) => `  Latchberry.${n} = ${n};`).join('\n');
const iife = `${body.split('\n')[0]}\n(function () {\n'use strict';\n${body.split('\n').slice(1).join('\n')}\n${attach}\n  Latchberry.Latchberry = Latchberry;\n  (typeof globalThis !== 'undefined' ? globalThis : self).Latchberry = Latchberry;\n})();\n`;
writeFileSync(join(root, 'dist', 'latchberry.js'), iife);

// "min": strip whole-line comments and indentation only (safe: never touches string contents).
const min = iife.split('\n').map((l) => l.trim()).filter((l, i) => i === 0 || (l && !l.startsWith('//') && !l.startsWith('/**') && !l.startsWith('* ') && l !== '*/' && l !== '*')).join('\n');
writeFileSync(join(root, 'dist', 'latchberry.min.js'), min + '\n');

copyFileSync(join(root, 'index.d.ts'), join(root, 'index.d.cts'));
console.log('built dist/index.mjs, dist/index.cjs, dist/latchberry.js, dist/latchberry.min.js, index.d.cts');
