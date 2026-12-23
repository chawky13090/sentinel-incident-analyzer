// Vérifie l'artefact final : CSP et empreintes, absence de ressources distantes, d'API réseau,
// de stockage persistant et d'évaluation dynamique ; cohérence de SHA256SUMS.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const file = 'dist/Sentinel_Incident_Analyzer.html';
const html = readFileSync(file, 'utf8');
const errors = [];
const ok = [];
const check = (cond, msg) => (cond ? ok : errors).push(msg);

const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html)?.[1] ?? '';
check(csp.includes("default-src 'none'"), "CSP : default-src 'none'");
for (const d of [
  "connect-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "worker-src 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'"
])
  check(csp.includes(d), `CSP : ${d}`);
check(!/unsafe-(inline|eval|hashes)/.test(csp), 'CSP : ni unsafe-inline, ni unsafe-eval');
const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script[^>]*>/gi)].map((m) => m[1]);
const outside = html.replace(scripts[0] ?? '', '');
const styles = [...outside.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style[^>]*>/gi)].map((m) => m[1]);
check(scripts.length === 1 && styles.length === 1, 'Un seul script et une seule feuille de style inline');
// Comptage insensible à la casse et aux attributs, hors contenu du script : aucun autre <script ...>/<style ...>.
check(
  (outside.match(/<script\b/gi) ?? []).length === 1,
  'Aucune autre balise script (casse et attributs compris)'
);
check(
  (outside.match(/<style\b/gi) ?? []).length === 1,
  'Aucune autre balise style (casse et attributs compris)'
);
const b64 = (s) => createHash('sha256').update(s, 'utf8').digest('base64');
check(csp.includes(`'sha256-${b64(scripts[0] ?? '')}'`), 'Empreinte CSP du script conforme');
check(csp.includes(`'sha256-${b64(styles[0] ?? '')}'`), 'Empreinte CSP du style conforme');
check(
  !/<script[^>]+src=/i.test(html) && !/<link[^>]+href=/i.test(html),
  'Aucun script ni feuille de style externe'
);
check(!/\s(src|href)=["']?(https?:)?\/\//i.test(html), 'Aucune ressource distante référencée');
check(!/\son[a-z]+=/i.test(outside), 'Aucun gestionnaire d’événement inline');
const js = scripts[0] ?? '';
for (const [re, label] of [
  [/\bfetch\s*\(/, 'fetch'],
  [/XMLHttpRequest/, 'XMLHttpRequest'],
  [/new WebSocket|EventSource|sendBeacon/, 'WebSocket/EventSource/sendBeacon'],
  [
    /localStorage|sessionStorage|document\.cookie|serviceWorker|caches\.open/,
    'stockage persistant en clair (seul IndexedDB, chiffré, est admis)'
  ],
  [/\beval\s*\(|new Function\s*\(|Function\(["'`]/, 'eval / Function'],
  [/\.innerHTML\s*=|outerHTML\s*=|insertAdjacentHTML|document\.write/, 'injection HTML']
])
  check(!re.test(js), `Bundle : absence de ${label}`);
// IndexedDB n'est admis que pour la sauvegarde chiffrée : une seule ouverture de base, nommée.
check(
  (js.match(/indexedDB\.open\(/g) ?? []).length <= 1 && (js.match(/\bindexedDB\b/g) ?? []).length <= 2,
  'IndexedDB limité au module de sauvegarde chiffrée'
);
const sums = readFileSync('dist/SHA256SUMS.txt', 'utf8');
const digest = createHash('sha256').update(readFileSync(file)).digest('hex');
check(sums.startsWith(digest), 'SHA256SUMS.txt correspond à l’artefact');
console.log(ok.map((m) => `OK   ${m}`).join('\n'));
if (errors.length) {
  console.error(errors.map((m) => `FAIL ${m}`).join('\n'));
  process.exit(1);
}
console.log(`\n${ok.length} contrôles réussis — SHA-256 ${digest}`);
