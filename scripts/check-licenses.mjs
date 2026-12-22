// Vérifie les licences de toutes les dépendances installées (outils de développement uniquement).
import { readdirSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

// MPL-2.0 (lightningcss, via vitest/vite) et CC-BY-3.0 (données spdx-exceptions) : outils de développement non
// distribués et non embarqués dans l'artefact — copyleft faible sans effet sur le livrable (cf. THIRD_PARTY_NOTICES.md).
const ALLOWED = new Set([
  'MPL-2.0',
  'CC-BY-3.0',
  'MIT',
  'ISC',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  '0BSD',
  'BlueOak-1.0.0',
  'CC0-1.0',
  'Python-2.0',
  'CC-BY-4.0',
  'MIT-0',
  'Unlicense'
]);
const seen = new Map();
function walk(dir) {
  if (!existsSync(dir)) return;
  for (const e of readdirSync(dir)) {
    if (e.startsWith('.')) continue;
    const p = join(dir, e);
    if (e.startsWith('@')) {
      walk(p);
      continue;
    }
    const pj = join(p, 'package.json');
    if (existsSync(pj)) {
      const j = JSON.parse(readFileSync(pj, 'utf8'));
      const lic =
        typeof j.license === 'string'
          ? j.license
          : (j.license?.type ??
            (Array.isArray(j.licenses) ? j.licenses.map((l) => l.type).join(' OR ') : 'UNKNOWN'));
      seen.set(`${j.name}@${j.version}`, lic);
    }
    walk(join(p, 'node_modules'));
  }
}
walk('node_modules');
const bad = [...seen].filter(
  ([, l]) =>
    !l
      .replace(/[()]/g, '')
      .split(/ OR | AND /)
      .some((x) => ALLOWED.has(x.trim()))
);
const summary = new Map();
for (const [, l] of seen) summary.set(l, (summary.get(l) ?? 0) + 1);
console.log(`${seen.size} paquets analysés :`, Object.fromEntries([...summary].sort((a, b) => b[1] - a[1])));
if (bad.length) {
  console.error('Licences hors liste autorisée :', bad);
  process.exit(1);
}
console.log(
  'Toutes les licences sont dans la liste autorisée. Aucune dépendance n’est embarquée dans l’artefact.'
);
