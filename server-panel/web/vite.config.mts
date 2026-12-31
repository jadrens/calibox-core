import * as path from 'path';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

import pkg from './package.json' with { type: 'json' };

export default defineConfig(({ mode }) => ({
  define: {
    __VERSION__: JSON.stringify(pkg.version),
  },
  base: './',
  server: {
    host: '127.0.0.1',
    port: 3001,
  },
  resolve: {
    alias: {
      '~': path.resolve(import.meta.dirname, './src'),
    },
  },
  publicDir: 'assets',
  build: {
    outDir: 'public',
  },
  plugins: [
    react(),
    mode === 'demo' && {
      name: 'demo-backend',
      transformIndexHtml: (html: string) =>
        html.replace(/data-base-url="[^"]*"/, 'data-base-url="https://demo.invalid"'),
    },
  ],
}));
