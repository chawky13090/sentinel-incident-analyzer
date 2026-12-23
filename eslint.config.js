import js from '@eslint/js';
import tseslint from 'typescript-eslint';
import security from 'eslint-plugin-security';

export default tseslint.config(
  { ignores: ['dist/**', 'node_modules/**', 'coverage/**', 'playwright-report/**', 'test-results/**'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  security.configs.recommended,
  {
    files: ['src/**/*.ts'],
    rules: {
      '@typescript-eslint/no-explicit-any': 'error',
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'security/detect-object-injection': 'off',
      'no-restricted-properties': [
        'error',
        { property: 'innerHTML', message: 'Utiliser textContent / el() (cf. SECURITY.md).' },
        { property: 'outerHTML', message: 'Interdit.' },
        { property: 'insertAdjacentHTML', message: 'Interdit.' },
        { object: 'document', property: 'write', message: 'Interdit.' },
        { object: 'window', property: 'localStorage', message: 'Pas de stockage persistant.' },
        { object: 'window', property: 'sessionStorage', message: 'Pas de stockage persistant.' },
        { object: 'window', property: 'indexedDB', message: 'Pas de stockage persistant.' }
      ],
      'no-restricted-globals': [
        'error',
        'localStorage',
        'sessionStorage',
        'indexedDB',
        'fetch',
        'XMLHttpRequest',
        'WebSocket',
        'EventSource'
      ]
    }
  },
  {
    files: ['scripts/**/*.mjs', 'tests/**/*.ts', '*.js', '*.ts'],
    languageOptions: {
      globals: { process: 'readonly', console: 'readonly', Buffer: 'readonly', URL: 'readonly' }
    },
    rules: { 'security/detect-non-literal-fs-filename': 'off', 'security/detect-child-process': 'off' }
  },
  {
    // Seule exception au « pas de stockage persistant » : la sauvegarde automatique chiffrée
    // (AES-256-GCM, aucune donnée en clair). Voir THREAT_MODEL.md.
    files: ['src/session/autosave.ts'],
    rules: {
      'no-restricted-globals': [
        'error',
        'localStorage',
        'sessionStorage',
        'fetch',
        'XMLHttpRequest',
        'WebSocket',
        'EventSource'
      ]
    }
  }
);
