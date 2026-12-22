import react from '@vitejs/plugin-react';
import * as path from 'path';
import { defineConfig } from 'vite';
import { VitePWA } from 'vite-plugin-pwa';

import pkg from './package.json' with { type: 'json' };

// https://vitejs.dev/config/
export default defineConfig(({ mode }) => ({
  define: {
    __VERSION__: JSON.stringify(pkg.version),
  },
  base: './',
  server: {
    host: '127.0.0.1',
    port: 3000,
  },
  resolve: {
    alias: {
      '~': path.resolve(import.meta.dirname, './src'),
      // country-flag-icons 的 exports 没导出原始 SVG 文件，这里直接指到目录，组图标按 URL 引用国旗
      'flag-svg': path.resolve(import.meta.dirname, './node_modules/country-flag-icons/3x2'),
    },
  },
  publicDir: 'assets',
  build: {
    // sourcemap: true,
    // the default value is 'dist'
    // which make more sense
    // but change this may break other people's tools
    outDir: 'public',
  },
  plugins: [
    react(),
    mode === 'demo' && {
      name: 'demo-backend',
      transformIndexHtml: (html: string) =>
        html.replace(/data-base-url="[^"]*"/, 'data-base-url="https://demo.invalid"'),
    },
    VitePWA({
      // 演示页不需要离线缓存，免得更新后仍显示旧版本
      disable: mode === 'demo',
      srcDir: 'src',
      outDir: 'public',
      filename: 'sw.ts',
      strategies: 'injectManifest',
      base: './',
      manifest: {
        name: 'Calibox Dashboard',
        short_name: 'Calibox',
        description: 'Web dashboard for calibox-core',
        icons: [
          {
            src: 'apple-touch-icon-precomposed.png',
            sizes: '512x512',
            type: 'image/png',
          },
        ],
      },
    }),
  ],
}));
