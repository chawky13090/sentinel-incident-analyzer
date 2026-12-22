// Génère les fixtures synthétiques (fixtures/synthetic) et malformées (fixtures/malformed). Déterministe.
import { build } from 'esbuild';
import { mkdirSync, writeFileSync } from 'node:fs';

const res = await build({
  entryPoints: ['src/application/demo-data.ts'],
  bundle: true,
  format: 'esm',
  write: false,
  platform: 'neutral'
});
const mod = await import(
  `data:text/javascript;base64,${Buffer.from(res.outputFiles[0].text).toString('base64')}`
);
mkdirSync('fixtures/synthetic', { recursive: true });
for (const f of mod.demoFiles()) writeFileSync(`fixtures/synthetic/${f.name}`, f.bytes);

const M = 'fixtures/malformed';
mkdirSync(M, { recursive: true });
const xss = [
  {
    threatInfo: {
      threatId: 'XSS-1',
      threatName: '<img src=x onerror=window.__pwned=1>',
      filePath: 'C:\\<script>window.__pwned=1</script>\\a.exe',
      originatorProcess: '"><svg onload=window.__pwned=1>',
      identifiedAt: '2026-11-01T00:00:00Z'
    },
    agentRealtimeInfo: { agentComputerName: 'javascript:alert(1)' },
    processes: [
      {
        name: '<iframe src=javascript:alert(1)>',
        pid: 1,
        commandLine: 'powershell -c "<b>bold</b>" https://evil.example.test/x'
      }
    ],
    __proto__: { polluted: true },
    constructor: { prototype: { polluted: true } }
  }
];
writeFileSync(`${M}/xss_payloads.json`, JSON.stringify(xss).replace('"__proto__"', '"__proto__"'));
writeFileSync(
  `${M}/proto_pollution.json`,
  '{"__proto__":{"polluted":"yes"},"threatInfo":{"threatId":"P1","__proto__":{"isAdmin":true}}}'
);
writeFileSync(`${M}/deep.json`, '['.repeat(5000) + ']'.repeat(5000));
writeFileSync(`${M}/truncated.json`, '{"data":[{"threatInfo":{"threatId":"T1"');
writeFileSync(`${M}/unclosed_quote.csv`, 'Threat ID,Threat Details\n1,"never closed\n2,ok\n');
writeFileSync(`${M}/ragged.csv`, 'a,b,c\n1,2\n3,4,5,6\n');
writeFileSync(
  `${M}/formula_injection.csv`,
  "Threat ID,Threat Details,Command Line\n1,=1+1,@SUM(A1)\n2,+cmd|' /C calc'!A0,-2+3\n"
);
writeFileSync(
  `${M}/latin1.csv`,
  Buffer.from('Threat ID;Threat Details;Endpoint\n1;Détection é à ç;POSTE\n', 'latin1')
);
writeFileSync(
  `${M}/utf16le.csv`,
  Buffer.concat([
    Buffer.from([0xff, 0xfe]),
    Buffer.from('Threat ID,Threat Details\n9,Menace UTF-16\n', 'utf16le')
  ])
);
writeFileSync(`${M}/binary.json`, Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]));
writeFileSync(`${M}/empty.csv`, '');
writeFileSync(
  `${M}/remote_resources.json`,
  JSON.stringify([
    {
      threatInfo: {
        threatId: 'R1',
        threatName:
          '<link rel=stylesheet href=https://evil.example.test/x.css><img src=https://evil.example.test/p.png>'
      }
    }
  ])
);
console.log('fixtures générées');
