// Build reproductible : bundle esbuild -> fichier HTML unique avec CSP par empreintes SHA-256.
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));

/**
 * Marque d'entreprise facultative, pour un build LOCAL uniquement (jamais en CI, jamais versionnée) :
 *   BRAND_NAME="Entreprise" BRAND_LOGO=chemin/logo.png npm run build
 * Formats : PNG, WebP, SVG (≤ 256 Kio). Un SVG contenant script, gestionnaire d'événement,
 * foreignObject ou référence externe est refusé (il serait de toute façon inerte dans <img>).
 */
function brandFromEnv() {
  const name = (process.env.BRAND_NAME ?? '').trim();
  const logoPath = (process.env.BRAND_LOGO ?? '').trim();
  if (!name && !logoPath) return undefined;
  // Caractères de contrôle refusés volontairement dans le nom de marque.
  // eslint-disable-next-line no-control-regex
  if (name.length > 40 || /[<>"'&\u0000-\u001f]/.test(name))
    throw new Error('BRAND_NAME invalide (≤ 40 caractères, sans <>"\'&).');
  let logo = '';
  if (logoPath) {
    const ext = logoPath.toLowerCase().split('.').pop();
    const mime = { png: 'image/png', webp: 'image/webp', svg: 'image/svg+xml' }[ext];
    if (!mime) throw new Error('BRAND_LOGO : formats acceptés PNG, WebP, SVG.');
    const buf = readFileSync(logoPath);
    if (buf.length > 256 * 1024) throw new Error('BRAND_LOGO : 256 Kio maximum.');
    const magicOk =
      (ext === 'png' &&
        buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) ||
      (ext === 'webp' &&
        buf.subarray(0, 4).toString() === 'RIFF' &&
        buf.subarray(8, 12).toString() === 'WEBP') ||
      (ext === 'svg' && /<svg[\s>]/i.test(buf.toString('utf8')));
    if (!magicOk) throw new Error('BRAND_LOGO : contenu non conforme à son extension.');
    if (
      ext === 'svg' &&
      /<script|\son\w+\s*=|foreignObject|(?:xlink:)?href\s*=\s*["'](?!#)|url\(\s*["']?(?!#)/i.test(
        buf.toString('utf8')
      )
    )
      throw new Error('BRAND_LOGO : SVG refusé (script, événement, foreignObject ou référence externe).');
    logo = `data:${mime};base64,${buf.toString('base64')}`;
  }
  console.log(
    `Marque locale intégrée : ${name || '(sans nom)'}${logo ? ' + logo' : ''} — ne pas versionner ce build.`
  );
  return { name, logo };
}
const brand = brandFromEnv();
const res = await build({
  entryPoints: ['src/main.ts'],
  bundle: true,
  format: 'iife',
  target: ['chrome109', 'edge109', 'firefox115'],
  minify: true,
  legalComments: 'none',
  write: false,
  charset: 'utf8',
  define: { 'process.env.NODE_ENV': '"production"', __BRAND__: brand ? JSON.stringify(brand) : 'undefined' }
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
// Un build avec marque d'entreprise va dans dist-local/ (ignoré par git) : dist/ reste l'artefact
// public, reproductible et attesté.
const outDir = brand ? 'dist-local' : 'dist';
mkdirSync(outDir, { recursive: true });
const out = `${outDir}/Sentinel_Incident_Analyzer.html`;
writeFileSync(out, html);
const sum = createHash('sha256').update(html).digest('hex');
writeFileSync(`${outDir}/SHA256SUMS.txt`, `${sum}  Sentinel_Incident_Analyzer.html\n`);
console.log(`${out} : ${(html.length / 1024).toFixed(0)} Kio — SHA-256 ${sum}`);
