// Détection simple de secrets dans le dépôt (clés, jetons, clés privées, mots de passe en dur).
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const PATTERNS = [
  [/-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----/, 'clé privée'],
  [/AKIA[0-9A-Z]{16}/, 'clé AWS'],
  [/gh[pousr]_[A-Za-z0-9]{36,}/, 'jeton GitHub'],
  [/xox[baprs]-[A-Za-z0-9-]{10,}/, 'jeton Slack'],
  [/sk-[A-Za-z0-9_-]{32,}/, 'clé API'],
  [/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/, 'JWT'],
  [/(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*["'][^"'\s]{8,}["']/i, 'secret en dur']
];
const SKIP = new Set([
  'node_modules',
  'dist',
  '.git',
  'coverage',
  'test-results',
  'playwright-report',
  'examples'
]);
const hits = [];
function walk(d) {
  // Type d'entrée fourni par readdir (pas de stat séparé avant lecture) ; liens symboliques ignorés.
  for (const ent of readdirSync(d, { withFileTypes: true })) {
    const e = ent.name;
    if (SKIP.has(e)) continue;
    const p = join(d, e);
    if (ent.isDirectory()) walk(p);
    else if (
      ent.isFile() &&
      /\.(ts|mjs|js|json|md|html|css|csv|txt|py|yml|yaml)$/.test(e) &&
      !e.startsWith('package-lock') &&
      !e.startsWith('sbom')
    ) {
      // Lecture unique puis contrôle de taille sur le contenu lu (pas de course vérification/lecture).
      const buf = readFileSync(p);
      if (buf.length >= 5_000_000) continue;
      const text = buf.toString('utf8');
      for (const [re, label] of PATTERNS) if (re.test(text)) hits.push(`${p} : ${label}`);
    }
  }
}
walk('.');
if (hits.length) {
  console.error(hits.join('\n'));
  process.exit(1);
}
console.log('Aucun secret détecté.');
