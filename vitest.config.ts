import { defineConfig } from 'vitest/config';
export default defineConfig({
  test: {
    include: ['tests/{unit,integration,security,performance,property}/**/*.test.ts'],
    environment: 'node',
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: ['src/ui/**', 'src/main.ts'],
      reporter: ['text-summary', 'json-summary'],
      // Seuils bloquants légèrement sous le niveau atteint : toute régression de couverture échoue.
      thresholds: { statements: 85, branches: 74, functions: 87, lines: 86 }
    }
  }
});
