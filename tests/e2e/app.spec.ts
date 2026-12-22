import { expect, test, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const APP = `file://${resolve('dist/Sentinel_Incident_Analyzer.html')}`;
const FIX = (n: string): string => resolve('fixtures/synthetic', n);

/** Ouvre l'application et collecte : requêtes, erreurs console, violations CSP. */
async function open(page: Page) {
  const requests: string[] = [];
  const errors: string[] = [];
  page.on('request', (r) => requests.push(r.url()));
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  page.on('pageerror', (e) => errors.push(e.message));
  await page.goto(APP);
  await expect(page.getByRole('heading', { name: 'Tableau de bord' })).toBeVisible();
  return { requests, errors };
}

test('ouverture locale : aucune requête réseau, aucune erreur, CSP présente', async ({ page }) => {
  const { requests, errors } = await open(page);
  await page.getByRole('button', { name: 'Mode démonstration' }).click();
  await expect(page.locator('.stat').first()).toBeVisible();
  expect(requests.every((u) => u.startsWith('file://'))).toBe(true);
  // Chrome signale la navigation file:// initiale comme requête ; Firefox non.
  expect(requests.length).toBeLessThanOrEqual(1);
  expect(errors).toEqual([]);
  const csp = await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute('content');
  expect(csp).toContain("connect-src 'none'");
  expect(csp).not.toContain('unsafe-inline');
  expect(csp).not.toContain('unsafe-eval');
});

test('la CSP bloque effectivement les connexions et scripts injectés', async ({ page }) => {
  await open(page);
  const result = await page.evaluate(async () => {
    const out: string[] = [];
    document.addEventListener('securitypolicyviolation', (e) => out.push(e.violatedDirective));
    try {
      await fetch('https://example.invalid/');
      out.push('fetch-ok');
    } catch {
      out.push('fetch-blocked');
    }
    const s = document.createElement('script');
    try {
      s.textContent = 'window.__injected = 1';
      out.push('tt-allowed');
    } catch {
      out.push('tt-blocked');
    }
    document.body.appendChild(s);
    try {
      document.body.insertAdjacentHTML('beforeend', '<img src=x onerror="window.__injected=2">');
      out.push('html-sink-allowed');
    } catch {
      out.push('html-sink-blocked');
    }
    await new Promise((r) => setTimeout(r, 100));
    return { out, injected: (window as unknown as { __injected?: number }).__injected };
  });
  expect(result.out).toContain('fetch-blocked');
  // eval : non testable via page.evaluate (le protocole DevTools contourne la CSP) ; l'absence de
  // 'unsafe-eval' est vérifiée sur la CSP et l'absence d'eval/Function dans le bundle par verify-dist.
  // Chromium applique Trusted Types (affectation refusée) ; Firefox applique la CSP script-src.
  if (result.out.includes('tt-blocked')) {
    expect(result.out).toContain('html-sink-blocked');
    expect(result.out).toContain('require-trusted-types-for');
  } else {
    expect(result.out).toContain('script-src-elem');
  }
  expect(result.out).toContain('connect-src');
  expect(result.out).not.toContain('fetch-ok');
  expect(result.injected).toBeUndefined();
});

test('parcours complet : import, recherche, chronologie, arbre, qualification, exports, réinitialisation', async ({
  page
}) => {
  const { requests, errors } = await open(page);
  await page.getByRole('button', { name: 'Importation' }).click();
  await page
    .locator('#file-picker')
    .setInputFiles([
      FIX('demo_threats.json'),
      FIX('demo_indicators.json'),
      FIX('demo_kill_report.csv'),
      FIX('demo_quarantine_report.csv'),
      FIX('demo_threats_export.csv'),
      FIX('demo_notes.txt')
    ]);
  await expect(page.getByText('Fichiers importés')).toBeVisible();
  await expect(page.getByText('Quarantine Report (CSV)')).toBeVisible();
  await expect(page.locator('.banner.demo')).toHaveCount(0);

  // Recherche globale
  await page.getByRole('searchbox', { name: /Recherche globale/ }).fill('comsvcs');
  await page.keyboard.press('Enter');
  await expect(page.locator('tr.clickable')).toHaveCount(1);
  await page.locator('tr.clickable').first().click();
  await expect(page.getByRole('heading', { name: /Vidage mémoire LSASS/ })).toBeVisible();

  // Chronologie et arbre
  await page.getByRole('tab', { name: 'Chronologie' }).click();
  await expect(page.getByText(/Mitigation : kill/).first()).toBeVisible();
  await page.getByRole('tab', { name: 'Processus & arbre' }).click();
  await page.locator('.tree-node').first().click();
  await expect(page.locator('.tree-details dl')).toBeVisible();
  const svgDl = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Exporter SVG' }).click();
  const svgText = readFileSync(await (await svgDl).path(), 'utf8');
  expect(svgText).toContain('<svg');
  expect(svgText).not.toMatch(/<script|onload=|href=/i);
  const pngDl = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Exporter PNG' }).click();
  const png = readFileSync(await (await pngDl).path());
  expect(png.subarray(1, 4).toString()).toBe('PNG');

  // Qualification manuelle
  await page.getByRole('tab', { name: 'Qualification' }).click();
  await page.getByLabel('Statut').selectOption('investigating');
  await page.getByLabel('Référence Jira').fill('SOC-123');
  await page.getByRole('button', { name: 'Enregistrer' }).click();
  await expect(page.locator('.b-status')).toHaveText('En cours d’investigation');

  // Rapports PDF / DOCX / XLSX / JSON
  await page.getByRole('button', { name: 'Rapport…' }).click();
  await page.getByRole('button', { name: 'Générer l’aperçu' }).click();
  await expect(page.locator('#report-preview textarea').first()).toBeVisible();
  for (const [btn, magic] of [
    ['PDF', '%PDF'],
    ['DOCX', 'PK'],
    ['JSON', '{']
  ] as const) {
    const dl = page.waitForEvent('download');
    await page.getByRole('button', { name: btn, exact: true }).click();
    const d = await dl;
    expect(d.suggestedFilename()).toMatch(/^rapport_technical_\d{4}-\d{2}-\d{2}\./);
    expect(
      readFileSync(await d.path())
        .subarray(0, magic.length)
        .toString('latin1')
    ).toBe(magic);
  }
  const xl = page.waitForEvent('download');
  await page.getByRole('button', { name: /Classeur XLSX/ }).click();
  expect(
    readFileSync(await (await xl).path())
      .subarray(0, 2)
      .toString()
  ).toBe('PK');

  // Session : export JSON puis réinitialisation
  await page.getByRole('button', { name: 'Session' }).click();
  await page.getByLabel('Chiffrer le dossier').uncheck();
  const caseDl = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Exporter', exact: true }).click();
  const caseText = readFileSync(await (await caseDl).path(), 'utf8');
  expect(JSON.parse(caseText).schema).toBe('sia-case/1');
  await page.getByRole('button', { name: /Effacer la session/ }).click();
  await expect(page.getByText(/Aucune donnée importée/)).toBeVisible();

  // Réimport du dossier : la qualification est restaurée
  await page.getByRole('button', { name: 'Session' }).click();
  await page
    .getByLabel('Dossier à réimporter')
    .setInputFiles({ name: 'dossier.json', mimeType: 'application/json', buffer: Buffer.from(caseText) });
  await page.getByRole('button', { name: 'Réimporter', exact: true }).click();
  await page.getByRole('button', { name: /^Incidents/ }).click();
  await expect(page.getByRole('cell', { name: 'En cours d’investigation' })).toBeVisible();

  expect(
    requests.filter((u) => !u.startsWith('file://') && !u.startsWith('blob:') && !u.startsWith('data:'))
  ).toEqual([]);
  expect(errors).toEqual([]);
});

test('dossier chiffré : export puis réimport avec phrase de passe', async ({ page }) => {
  await open(page);
  await page.getByRole('button', { name: 'Mode démonstration' }).click();
  await page.getByRole('button', { name: 'Session' }).click();
  await page.getByLabel('Phrase de passe', { exact: true }).fill('phrase-de-passe-de-test-42');
  const dl = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Exporter', exact: true }).click();
  const enc = readFileSync(await (await dl).path(), 'utf8');
  expect(enc).toContain('SIA-ENC1');
  expect(enc).not.toContain('LAB-WS-001');
  await page.getByRole('button', { name: /Effacer la session/ }).click();
  await page.getByRole('button', { name: 'Session' }).click();
  await page
    .getByLabel('Dossier à réimporter')
    .setInputFiles({ name: 'd.json', mimeType: 'application/json', buffer: Buffer.from(enc) });
  await page.getByLabel('Phrase de passe du dossier').fill('mauvaise-phrase-de-passe');
  await page.getByRole('button', { name: 'Réimporter', exact: true }).click();
  await expect(page.getByText(/phrase de passe incorrecte/)).toBeVisible();
  await page.getByLabel('Phrase de passe du dossier').fill('phrase-de-passe-de-test-42');
  await page.getByRole('button', { name: 'Réimporter', exact: true }).click();
  await expect(page.locator('.stat').first()).toBeVisible();
});

test('données hostiles affichées comme texte inerte', async ({ page }) => {
  await open(page);
  await page.getByRole('button', { name: 'Importation' }).click();
  await page.locator('#file-picker').setInputFiles([resolve('fixtures/malformed/xss_payloads.json')]);
  await page.getByRole('button', { name: /^Incidents/ }).click();
  await page.locator('tr.clickable').first().click();
  await page.getByRole('tab', { name: 'Données brutes' }).click();
  const pwned = await page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned);
  expect(pwned).toBeUndefined();
  expect(await page.locator('img[src^="x"], svg script, iframe').count()).toBe(0);
  await expect(page.getByText('<img src=x onerror=window.__pwned=1>').first()).toBeVisible();
});

test('navigation clavier et thème sombre', async ({ page }) => {
  await open(page);
  const theme = (): Promise<string | undefined> =>
    page.evaluate(() => document.documentElement.dataset['theme']);
  expect(await theme()).toBe('cyber');
  for (const next of ['dark', 'light', 'cyber']) {
    await page.getByRole('button', { name: /thème/i }).click();
    expect(await theme()).toBe(next);
  }
  await page.keyboard.press('Tab');
  await expect(page.locator(':focus')).toBeVisible();
});
