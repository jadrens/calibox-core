import * as path from 'path';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

import pkg from './package.json' with { type: 'json' };

export default defineConfig({
  define: {
    __VERSION__: JSON.stringify(pkg.version),
  },
  resolve: {
    alias: {
      '~': path.resolve(import.meta.dirname, './src'),
    },
  },
  plugins: [react()],
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/__tests__/**/*.test.{ts,tsx}'],
    clearMocks: true,
    restoreMocks: true,
    coverage: {
      provider: 'v8',
      reporter: ['text', 'text-summary', 'lcov', 'json-summary'],
      reportsDirectory: './coverage',
      include: [
        'src/api/**/*.ts',
        'src/auth/**/*.ts',
        'src/crypto/**/*.ts',
        'src/share/**/*.ts',
        'src/yaml/**/*.ts',
        'src/components/LoginView.tsx',
      ],
      exclude: [
        'src/__tests__/**',
        'src/test/**',
        'src/demo/**',
        '**/*.d.ts',
      ],
      thresholds: {
        lines: 80,
        statements: 75,
        functions: 75,
        branches: 60,
      },
    },
  },
});
