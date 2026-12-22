// Build reproductible : bundle esbuild -> fichier HTML unique avec CSP par empreintes SHA-256.
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const res = await build({
  entryPoints: ['src/main.ts'],
  bundle: true,
  format: 'iife',
  target: ['chrome109', 'edge109', 'firefox115'],
  minify: true,
  legalComments: 'none',
  write: false,
  charset: 'utf8',
  define: { 'process.env.NODE_ENV': '"production"' }
});
let script = res.outputFiles[0].text.trim();
// Empêche toute fermeture prématurée de la balise <script>.
script = script.replace(/<\/(script)/gi, '<\\/$1').replace(/<!--/g, '<\\!--');
const style = readFileSync('src/styles/app.css', 'utf8')
  .trim()
  .replace(/\s*\n\s*/g, '');
const h = (s) => `'sha256-${createHash('sha256').update(s, 'utf8').digest('base64')}'`;
const csp = [
  "default-src 'none'",
  `script-src ${h(script)}`,
  `style-src ${h(style)}`,
  'img-src blob: data:',
  "connect-src 'none'",
  "font-src 'none'",
  "media-src 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "worker-src 'none'",
  "manifest-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'"
].join('; ');
const html = readFileSync('scripts/template.html', 'utf8')
  .replace('__CSP__', csp)
  .replace('__VERSION__', pkg.version)
  .replace('__STYLE__', () => style)
  .replace('__SCRIPT__', () => script);
mkdirSync('dist', { recursive: true });
const out = 'dist/Sentinel_Incident_Analyzer.html';
writeFileSync(out, html);
const sum = createHash('sha256').update(html).digest('hex');
writeFileSync('dist/SHA256SUMS.txt', `${sum}  Sentinel_Incident_Analyzer.html\n`);
console.log(`${out} : ${(html.length / 1024).toFixed(0)} Kio — SHA-256 ${sum}`);
