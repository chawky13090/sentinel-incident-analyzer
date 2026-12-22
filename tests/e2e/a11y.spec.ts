import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { resolve } from 'node:path';

const URL = 'file://' + resolve('dist/Sentinel_Incident_Analyzer.html');
const VIEWS = [
  'Tableau de bord',
  'Importation',
  'Incidents',
  'Chronologie',
  'Corrélations',
  'IOC',
  'MITRE ATT&CK',
  'Agents IA',
  'Règles',
  'Rapports',
  'Session',
  'Paramètres'
];

const CLICKS: Record<string, number> = { cyber: 0, sombre: 1, clair: 2 };
for (const theme of ['cyber', 'sombre', 'clair']) {
  test(`accessibilité WCAG 2.2 AA — toutes les vues, thème ${theme}`, async ({ page }) => {
    await page.goto(URL);
    await page.getByRole('button', { name: 'Mode démonstration' }).click();
    for (let i = 0; i < CLICKS[theme]!; i++) await page.getByRole('button', { name: /thème/i }).click();
    const report: string[] = [];
    for (const v of VIEWS) {
      await page.getByRole('navigation').getByRole('button', { name: v, exact: false }).first().click();
      const r = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
        .analyze();
      for (const x of r.violations)
        report.push(`${v} : ${x.id} (${x.impact}) ×${x.nodes.length} — ${x.nodes[0]?.target.join(' ')}`);
    }
    expect(report, report.join('\n')).toEqual([]);
  });
}
