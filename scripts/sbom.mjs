// SBOM CycloneDX 1.5 de l'artefact (dist/sbom.json) + SBOM de la chaîne de développement (docs/sbom-dev.json).
// L'artefact n'embarque AUCUNE dépendance tierce à l'exécution : seuls le code du projet et un
// sous-ensemble de données MITRE ATT&CK y figurent.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const html = readFileSync('dist/Sentinel_Incident_Analyzer.html');
const epoch = process.env.SOURCE_DATE_EPOCH
  ? new Date(Number(process.env.SOURCE_DATE_EPOCH) * 1000).toISOString()
  : '2026-12-22T00:00:00.000Z';
const sbom = {
  bomFormat: 'CycloneDX',
  specVersion: '1.5',
  serialNumber: `urn:uuid:${createHash('sha256')
    .update(html)
    .digest('hex')
    .replace(/^(.{8})(.{4})(.{4})(.{4})(.{12}).*$/, '$1-$2-$3-$4-$5')}`,
  version: 1,
  metadata: {
    timestamp: epoch,
    tools: { components: [{ type: 'application', name: 'scripts/sbom.mjs', version: pkg.version }] },
    component: {
      type: 'application',
      'bom-ref': 'sia',
      name: 'Sentinel_Incident_Analyzer.html',
      version: pkg.version,
      licenses: [{ license: { id: pkg.license } }],
      hashes: [{ alg: 'SHA-256', content: createHash('sha256').update(html).digest('hex') }]
    }
  },
  components: [
    {
      type: 'data',
      'bom-ref': 'mitre-attack-subset',
      name: 'MITRE ATT&CK Enterprise (sous-ensemble local, 39 techniques)',
      version: 'v15',
      supplier: { name: 'The MITRE Corporation' },
      licenses: [
        {
          license: {
            name: 'MITRE ATT&CK Terms of Use',
            url: 'https://attack.mitre.org/resources/legal-and-branding/terms-of-use/'
          }
        }
      ]
    }
  ],
  dependencies: [{ ref: 'sia', dependsOn: ['mitre-attack-subset'] }]
};
writeFileSync('dist/sbom.json', `${JSON.stringify(sbom, null, 2)}\n`);
execFileSync(
  'npx',
  [
    '--no-install',
    'cyclonedx-npm',
    '--omit',
    'optional',
    '--output-reproducible',
    '--ignore-npm-errors',
    '--output-file',
    'docs/sbom-dev.json'
  ],
  { stdio: 'inherit' }
);
const sums = readFileSync('dist/SHA256SUMS.txt', 'utf8')
  .split('\n')
  .filter((l) => l && !l.endsWith('sbom.json'));
sums.push(`${createHash('sha256').update(readFileSync('dist/sbom.json')).digest('hex')}  sbom.json`);
writeFileSync('dist/SHA256SUMS.txt', `${sums.join('\n')}\n`);
console.log('dist/sbom.json et docs/sbom-dev.json générés.');
