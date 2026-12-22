import '~/styles/main.scss';

import React from 'react';
import { createRoot } from 'react-dom/client';

import App from './App';
import { registerAppBootstrap } from './app/bootstrap';
import * as swRegistration from './swRegistration';

const rootEl = document.getElementById('app');
if (!rootEl) {
  throw new Error('Cannot find #app root element');
}

// 浏览器要等排版时碰到用这些字体的文字才去下载，代理页上万个节点排完版后字体才到，
// 换字体又得整页重排一遍。启动时就开始下，赶在 /proxies 数据回来、第一次大排版之前到位
document.fonts?.load('400 1em "Roboto Mono"').catch(() => undefined);
document.fonts?.load('1em "_Twemoji Mozilla"', '\u{1F1ED}\u{1F1F0}').catch(() => undefined);

const root = createRoot(rootEl);

if (import.meta.env.MODE === 'demo') {
  // 演示构建：先装好浏览器内的示例后端再渲染，见 src/demo
  void import('./demo').then(() => root.render(<App />));
} else {
  root.render(<App />);
  swRegistration.register();
}

registerAppBootstrap(rootEl);
