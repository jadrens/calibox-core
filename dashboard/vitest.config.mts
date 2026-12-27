import react from '@vitejs/plugin-react';
import * as path from 'path';
import { defineConfig } from 'vitest/config';

import pkg from './package.json' with { type: 'json' };

export default defineConfig({
  define: {
    __VERSION__: JSON.stringify(pkg.version),
  },
  resolve: {
    alias: {
      '~': path.resolve(import.meta.dirname, './src'),
      'flag-svg': path.resolve(import.meta.dirname, './node_modules/country-flag-icons/3x2'),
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
        'src/misc/**/*.ts',
        'src/store/**/*.{ts,tsx}',
        'src/modules/**/{hooks,utils,relay-names}.ts',
        'src/components/connections/{Connections,ConnectionTable,ConnectionStats,ConnectionCard,ModalCloseAllConnections}.tsx',
        'src/components/proxies/{ProxyGroup,ProxyList,ProxyLatency}.tsx',
      ],
      exclude: [
        'src/__tests__/**',
        'src/test/**',
        'src/demo/**',
        'src/store/types.ts',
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
